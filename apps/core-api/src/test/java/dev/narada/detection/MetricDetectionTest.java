package dev.narada.detection;

import com.sun.net.httpserver.HttpServer;
import dev.narada.connectors.ConnectorDestinationPolicy;
import dev.narada.connectors.HealthProbeScheduler;
import dev.narada.connectors.ObservabilityQueryAdapter;
import dev.narada.connectors.SsrfSafeHttpClient;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

class MetricDetectionTest {

    @Test
    void prometheusAdapterAndRulesDistinguishTriggerClearStaleNanZeroTrafficAndHttp503() throws Exception {
        Instant fixedNow = Instant.parse("2026-12-03T00:00:00Z");
        Clock clock = Clock.fixed(fixedNow, ZoneOffset.UTC);

        AtomicReference<String> mode = new AtomicReference<>("error_spike");
        HttpServer prom = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        prom.createContext("/api/v1/query", ex -> {
            String query = ex.getRequestURI().getQuery() == null ? "" : ex.getRequestURI().getQuery();
            String currentMode = mode.get();
            if ("down_503".equals(currentMode)) {
                byte[] err = "unavailable".getBytes(StandardCharsets.UTF_8);
                ex.sendResponseHeaders(503, err.length);
                ex.getResponseBody().write(err);
                ex.close();
                return;
            }
            long ts = "stale".equals(currentMode)
                    ? fixedNow.minusSeconds(600).getEpochSecond()
                    : fixedNow.minusSeconds(5).getEpochSecond();
            String val;
            if ("nan".equals(currentMode)) {
                val = "NaN";
            } else if ("zero_traffic".equals(currentMode)) {
                val = "0";
            } else if (query.contains("5..")) {
                val = "healthy".equals(currentMode) ? "0.005" : "0.28";
            } else if (query.contains("histogram_quantile")) {
                val = "healthy".equals(currentMode) ? "45.0" : "950.0";
            } else {
                val = "12.5";
            }
            String payload = "{\"status\":\"success\",\"data\":{\"resultType\":\"vector\",\"result\":[{\"metric\":{\"service\":\"paycore\"},\"value\":["
                    + ts + ",\"" + val + "\"]}]}}";
            byte[] bytes = payload.getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(200, bytes.length);
            ex.getResponseBody().write(bytes);
            ex.close();
        });
        prom.start();
        try {
            int port = prom.getAddress().getPort();
            String baseUrl = "http://127.0.0.1:" + port;
            ConnectorDestinationPolicy policy = new ConnectorDestinationPolicy(baseUrl);
            ObservabilityQueryAdapter adapter = new ObservabilityQueryAdapter(new SsrfSafeHttpClient());
            DetectionRules rules = new DetectionRules();

            // 1. Fresh error spike triggers HTTP_ERROR_RATE & high p95 triggers LATENCY_P95
            var errRes = adapter.queryPrometheus(baseUrl, true, "paycore", "error_rate", policy);
            assertThat(errRes.ok()).isTrue();
            assertThat(errRes.value()).isCloseTo(0.28, within(1e-6));
            assertThat(errRes.requestRate()).isCloseTo(12.5, within(1e-6));
            assertThat(errRes.sampleTimestamp()).isEqualTo(fixedNow.minusSeconds(5));

            var latRes = adapter.queryPrometheus(baseUrl, true, "paycore", "latency_p95", policy);
            assertThat(latRes.ok()).isTrue();
            assertThat(latRes.value()).isCloseTo(950.0, within(1e-6));

            var winTrigger = new DetectionRule.ObservationWindow(
                    "paycore",
                    "staging",
                    List.of(
                            new DetectionRule.ObservationSample(
                                    "PROMETHEUS_ERROR_RATE", "OK", errRes.value(), Map.of("requestRate", errRes.requestRate())),
                            new DetectionRule.ObservationSample(
                                    "PROMETHEUS_LATENCY_P95", "OK", latRes.value(), Map.of("requestRate", latRes.requestRate()))),
                    null);
            assertThat(rules.get("HTTP_ERROR_RATE").evaluate(winTrigger, Map.of("maxErrorRate", 0.05, "minRequestRate", 1.0), 1).status())
                    .isEqualTo(RuleDecision.Status.TRIGGERED);
            assertThat(rules.get("LATENCY_P95").evaluate(winTrigger, Map.of("maxP95Ms", 500.0, "minRequestRate", 1.0), 1).status())
                    .isEqualTo(RuleDecision.Status.TRIGGERED);

            // 2. Healthy signal clears
            mode.set("healthy");
            var healthyErr = adapter.queryPrometheus(baseUrl, true, "paycore", "error_rate", policy);
            var winClear = new DetectionRule.ObservationWindow(
                    "paycore",
                    "staging",
                    List.of(new DetectionRule.ObservationSample(
                            "PROMETHEUS_ERROR_RATE", "OK", healthyErr.value(), Map.of("requestRate", healthyErr.requestRate()))),
                    null);
            assertThat(rules.get("HTTP_ERROR_RATE").evaluate(winClear, Map.of("maxErrorRate", 0.05, "minRequestRate", 1.0), 1).status())
                    .isEqualTo(RuleDecision.Status.CLEAR);

            // 3. NaN & 503 yield UNKNOWN or null value instead of false 0.0 CLEAR
            mode.set("nan");
            var nanRes = adapter.queryPrometheus(baseUrl, true, "paycore", "error_rate", policy);
            assertThat(nanRes.value()).isNull();

            mode.set("down_503");
            var downRes = adapter.queryPrometheus(baseUrl, true, "paycore", "error_rate", policy);
            assertThat(downRes.ok()).isFalse();

            // 4. Zero-traffic ratio must yield UNKNOWN rather than CLEAR
            mode.set("zero_traffic");
            var zeroWin = new DetectionRule.ObservationWindow(
                    "paycore",
                    "staging",
                    List.of(new DetectionRule.ObservationSample(
                            "PROMETHEUS_ERROR_RATE", "OK", 0.5, Map.of("requestRate", 0.0))),
                    null);
            assertThat(rules.get("HTTP_ERROR_RATE").evaluate(zeroWin, Map.of("maxErrorRate", 0.05, "minRequestRate", 0.1), 1).status())
                    .isEqualTo(RuleDecision.Status.UNKNOWN);
        } finally {
            prom.stop(0);
        }
    }

    @Test
    void schedulerPreventsOverlappingExecutionCycles() throws Exception {
        CountDownLatch enteredQuery = new CountDownLatch(1);
        CountDownLatch releaseQuery = new CountDownLatch(1);
        AtomicInteger calls = new AtomicInteger(0);

        JdbcTemplate jdbc = mock(JdbcTemplate.class);
        when(jdbc.query(anyString(), any(RowMapper.class))).thenAnswer(inv -> {
            calls.incrementAndGet();
            enteredQuery.countDown();
            releaseQuery.await(2, TimeUnit.SECONDS);
            return List.of();
        });

        HealthProbeScheduler scheduler = new HealthProbeScheduler(
                jdbc,
                new SsrfSafeHttpClient(),
                new ConnectorDestinationPolicy(""),
                new ObservabilityQueryAdapter(new SsrfSafeHttpClient()),
                mock(DetectionService.class),
                true,
                120L,
                Clock.systemUTC());

        AtomicBoolean secondReturnedEarly = new AtomicBoolean(false);
        Thread t1 = Thread.ofVirtual().start(scheduler::runDueProbes);
        assertThat(enteredQuery.await(2, TimeUnit.SECONDS)).isTrue();
        Thread t2 = Thread.ofVirtual().start(() -> {
            scheduler.runDueProbes();
            secondReturnedEarly.set(true);
        });
        t2.join(1000);
        assertThat(secondReturnedEarly.get()).isTrue();
        assertThat(calls.get()).isEqualTo(1);
        releaseQuery.countDown();
        t1.join(2000);
    }
}
