package dev.narada.connectors;

import java.io.IOException;
import java.net.InetAddress;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** Fixed-template Prometheus and Loki adapters; never accepts arbitrary PromQL/LogQL from models. */
@Component
public class ObservabilityQueryAdapter {
    private static final JsonMapper JSON = JsonMapper.builder().build();
    private final SsrfSafeHttpClient http;

    public ObservabilityQueryAdapter(SsrfSafeHttpClient http) {
        this.http = http;
    }

    public record MetricWindowResult(
            boolean ok,
            String template,
            String serviceLabel,
            Double value,
            Instant sampleTimestamp,
            Double requestRate,
            String rawExcerpt) {}

    public record LogExcerptResult(boolean ok, int lineCount, List<String> lines, boolean truncated) {}

    public MetricWindowResult queryPrometheus(
            String baseUrl, boolean allowPrivateNetwork, String serviceLabel, String templateName) throws IOException {
        return queryPrometheus(baseUrl, allowPrivateNetwork, serviceLabel, templateName, null);
    }

    public MetricWindowResult queryPrometheus(
            String baseUrl,
            boolean allowPrivateNetwork,
            String serviceLabel,
            String templateName,
            ConnectorDestinationPolicy destinationPolicy) throws IOException {
        String safeLabel = sanitizeLabel(serviceLabel);
        String promql = switch (templateName) {
            case "up" -> "up{service=\"" + safeLabel + "\"}";
            case "error_rate" -> "sum(rate(http_server_requests_seconds_count{service=\"" + safeLabel
                    + "\",status=~\"5..\"}[5m])) / clamp_min(sum(rate(http_server_requests_seconds_count{service=\""
                    + safeLabel + "\"}[5m])), 1)";
            case "latency_p95" -> "histogram_quantile(0.95, sum(rate(http_server_requests_seconds_bucket{service=\""
                    + safeLabel + "\"}[5m])) by (le)) * 1000";
            case "request_rate" -> "sum(rate(http_server_requests_seconds_count{service=\"" + safeLabel + "\"}[5m]))";
            default -> throw new IllegalArgumentException("Unsupported Prometheus query template");
        };
        if (destinationPolicy != null) {
            destinationPolicy.verifyDestination(baseUrl, allowPrivateNetwork, InetAddress::getAllByName);
        }
        String url = stripTrailingSlash(baseUrl) + "/api/v1/query?query="
                + URLEncoder.encode(promql, StandardCharsets.UTF_8);
        SsrfSafeHttpClient.HttpResult res = http.fetch(
                url, false, allowPrivateNetwork, 32_768, InetAddress::getAllByName, destinationPolicy);
        if (res.statusCode() != 200) {
            return new MetricWindowResult(false, templateName, safeLabel, null, null, null, "HTTP " + res.statusCode());
        }
        JsonNode root = JSON.readTree(res.body());
        JsonNode results = root.path("data").path("result");
        if (!results.isArray() || results.isEmpty()) {
            return new MetricWindowResult(true, templateName, safeLabel, null, null, null, "empty series");
        }
        JsonNode valueTuple = results.get(0).path("value");
        Instant sampleTs = parsePromTimestamp(valueTuple.path(0));
        Double parsed = parseFiniteDouble(valueTuple.path(1).asText(""));
        Double reqRate = null;
        if (("error_rate".equals(templateName) || "latency_p95".equals(templateName)) && parsed != null) {
            MetricWindowResult rateRes = queryPrometheus(
                    baseUrl, allowPrivateNetwork, serviceLabel, "request_rate", destinationPolicy);
            if (rateRes.ok()) {
                reqRate = rateRes.value();
            }
        }
        return new MetricWindowResult(
                true,
                templateName,
                safeLabel,
                parsed,
                sampleTs,
                reqRate,
                res.body().substring(0, Math.min(res.body().length(), 1024)));
    }

    public LogExcerptResult queryLoki(
            String baseUrl, boolean allowPrivateNetwork, String serviceLabel,
            Instant start, Instant end, int limit) throws IOException {
        return queryLoki(baseUrl, allowPrivateNetwork, serviceLabel, start, end, limit, null);
    }

    public LogExcerptResult queryLoki(
            String baseUrl,
            boolean allowPrivateNetwork,
            String serviceLabel,
            Instant start,
            Instant end,
            int limit,
            ConnectorDestinationPolicy destinationPolicy) throws IOException {
        String safeLabel = sanitizeLabel(serviceLabel);
        int boundedLimit = Math.clamp(limit, 1, 50);
        String logql = "{service=\"" + safeLabel + "\"}";
        long startNs = start.getEpochSecond() * 1_000_000_000L;
        long endNs = end.getEpochSecond() * 1_000_000_000L;
        if (destinationPolicy != null) {
            destinationPolicy.verifyDestination(baseUrl, allowPrivateNetwork, InetAddress::getAllByName);
        }
        String url = stripTrailingSlash(baseUrl)
                + "/loki/api/v1/query_range?query=" + URLEncoder.encode(logql, StandardCharsets.UTF_8)
                + "&start=" + startNs + "&end=" + endNs + "&limit=" + boundedLimit;
        SsrfSafeHttpClient.HttpResult res = http.fetch(
                url, false, allowPrivateNetwork, 49_152, InetAddress::getAllByName, destinationPolicy);
        if (res.statusCode() != 200) {
            return new LogExcerptResult(false, 0, List.of("HTTP " + res.statusCode()), false);
        }
        JsonNode root = JSON.readTree(res.body());
        List<String> lines = new java.util.ArrayList<>();
        for (JsonNode stream : root.path("data").path("result")) {
            for (JsonNode entry : stream.path("values")) {
                if (lines.size() >= boundedLimit) {
                    return new LogExcerptResult(true, lines.size(), lines, true);
                }
                String line = entry.path(1).asText("");
                if (!line.isEmpty()) {
                    lines.add(line.substring(0, Math.min(line.length(), 512)));
                }
            }
        }
        return new LogExcerptResult(true, lines.size(), lines, false);
    }

    private static Instant parsePromTimestamp(JsonNode node) {
        if (node == null || node.isMissingNode() || node.isNull()) {
            return null;
        }
        try {
            double sec = node.asDouble(Double.NaN);
            if (!Double.isFinite(sec) || sec <= 0) {
                return null;
            }
            return Instant.ofEpochMilli((long) (sec * 1000.0));
        } catch (RuntimeException ex) {
            return null;
        }
    }

    private static Double parseFiniteDouble(String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        try {
            double val = Double.parseDouble(raw.trim());
            return Double.isFinite(val) ? val : null;
        } catch (NumberFormatException ex) {
            return null;
        }
    }

    public static String sanitizeLabel(String label) {
        if (label == null || !label.matches("[A-Za-z0-9_.:-]{1,64}")) {
            throw new IllegalArgumentException("Invalid observability label");
        }
        return label;
    }

    private static String stripTrailingSlash(String url) {
        SsrfSafeHttpClient.validateUri(url);
        return url.endsWith("/") ? url.substring(0, url.length() - 1) : url;
    }
}
