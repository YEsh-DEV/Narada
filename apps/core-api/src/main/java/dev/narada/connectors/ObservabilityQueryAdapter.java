package dev.narada.connectors;

import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Map;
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

    public record MetricWindowResult(boolean ok, String template, String serviceLabel, Double value, String rawExcerpt) {}
    public record LogExcerptResult(boolean ok, int lineCount, List<String> lines, boolean truncated) {}

    public MetricWindowResult queryPrometheus(
            String baseUrl, boolean allowPrivateNetwork, String serviceLabel, String templateName) throws IOException {
        String safeLabel = sanitizeLabel(serviceLabel);
        String promql = switch (templateName) {
            case "up" -> "up{service=\"" + safeLabel + "\"}";
            case "error_rate" -> "sum(rate(http_server_requests_seconds_count{service=\"" + safeLabel
                    + "\",status=~\"5..\"}[5m])) / clamp_min(sum(rate(http_server_requests_seconds_count{service=\""
                    + safeLabel + "\"}[5m])), 1)";
            case "latency_p95" -> "histogram_quantile(0.95, sum(rate(http_server_requests_seconds_bucket{service=\""
                    + safeLabel + "\"}[5m])) by (le)) * 1000";
            default -> throw new IllegalArgumentException("Unsupported Prometheus query template");
        };
        String url = stripTrailingSlash(baseUrl) + "/api/v1/query?query="
                + URLEncoder.encode(promql, StandardCharsets.UTF_8);
        SsrfSafeHttpClient.HttpResult res = http.fetch(url, false, allowPrivateNetwork, 32_768);
        if (res.statusCode() != 200) {
            return new MetricWindowResult(false, templateName, safeLabel, null, "HTTP " + res.statusCode());
        }
        JsonNode root = JSON.readTree(res.body());
        JsonNode results = root.path("data").path("result");
        if (!results.isArray() || results.isEmpty()) {
            return new MetricWindowResult(true, templateName, safeLabel, null, "empty series");
        }
        String numStr = results.get(0).path("value").path(1).asText("");
        Double parsed = numStr.isEmpty() ? null : Double.parseDouble(numStr);
        return new MetricWindowResult(true, templateName, safeLabel, parsed,
                res.body().substring(0, Math.min(res.body().length(), 1024)));
    }

    public LogExcerptResult queryLoki(
            String baseUrl, boolean allowPrivateNetwork, String serviceLabel,
            Instant start, Instant end, int limit) throws IOException {
        String safeLabel = sanitizeLabel(serviceLabel);
        int boundedLimit = Math.clamp(limit, 1, 50);
        String logql = "{service=\"" + safeLabel + "\"}";
        long startNs = start.getEpochSecond() * 1_000_000_000L;
        long endNs = end.getEpochSecond() * 1_000_000_000L;
        String url = stripTrailingSlash(baseUrl)
                + "/loki/api/v1/query_range?query=" + URLEncoder.encode(logql, StandardCharsets.UTF_8)
                + "&start=" + startNs + "&end=" + endNs + "&limit=" + boundedLimit;
        SsrfSafeHttpClient.HttpResult res = http.fetch(url, false, allowPrivateNetwork, 49_152);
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
