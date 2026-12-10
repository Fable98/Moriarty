package dev.investigator.tools;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import dev.investigator.audit.NoOpAuditService;
import dev.investigator.investigation.InvestigationObservability;
import dev.investigator.observability.InvestigatorMetrics;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import io.micrometer.observation.ObservationRegistry;
import dev.investigator.config.InvestigatorProperties;
import dev.investigator.domain.Evidence;
import dev.investigator.domain.EvidenceType;
import dev.investigator.evidence.EvidenceService;
import dev.investigator.evidence.LogSummarizer;
import dev.investigator.evidence.MetricSummarizer;
import dev.investigator.evidence.TraceSummarizer;
import dev.investigator.integration.changes.ChangeClient;
import dev.investigator.integration.logs.LogClient;
import dev.investigator.integration.logs.LogSearchResult;
import dev.investigator.ratelimit.LocalRateLimiter;
import dev.investigator.ratelimit.RateLimitProperties;
import dev.investigator.ratelimit.RateLimiter;
import dev.investigator.integration.metrics.MetricsClient;
import dev.investigator.integration.metrics.PrometheusMetricsClient;
import dev.investigator.integration.traces.TraceClient;
import dev.investigator.investigation.InvestigationContext;
import dev.investigator.investigation.InvestigationContextRegistry;
import dev.investigator.runbook.RunbookCatalog;
import dev.investigator.store.EvidenceRepository;
import dev.investigator.testsupport.InvestigatorSpringBootTest;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

/** Demo-scenario examples for each tool, the metric step formula, and the error paths. */
@InvestigatorSpringBootTest
class ObservabilityToolsSmokeTest {

    private static final Instant A = Instant.parse("2026-11-23T14:40:00Z");
    private static final String START = "2026-11-23T13:40:00Z";
    private static final String END = "2026-11-23T14:50:00Z";
    private static final String ERROR_RATIO_QUERY =
            "sum(rate(http_requests_total{service=\"checkout-api\",status=~\"5..\"}[5m]))"
                    + " / sum(rate(http_requests_total{service=\"checkout-api\"}[5m]))";

    @Autowired
    ObservabilityTools tools;

    @Autowired
    InvestigationContextRegistry registry;

    @Autowired
    EvidenceRepository repository;

    @Autowired
    ObjectMapper mapper;

    @Autowired
    ToolGuard guard;

    @Autowired
    EvidenceService evidenceService;

    @Autowired
    MetricsClient metrics;

    @Autowired
    TraceClient traces;

    @Autowired
    ChangeClient changes;

    @Autowired
    RunbookCatalog runbooks;

    @Autowired
    MetricSummarizer metricSummarizer;

    @Autowired
    LogSummarizer logSummarizer;

    @Autowired
    TraceSummarizer traceSummarizer;

    @Autowired
    InvestigatorProperties properties;

    @Autowired
    Clock clock;

    @Autowired
    RateLimiter rateLimiter;

    String incidentId;

    @BeforeEach
    void registerContext() {
        byte[] bytes = new byte[6];
        ThreadLocalRandom.current().nextBytes(bytes);
        incidentId = "inc-" + HexFormat.of().formatHex(bytes);
        registry.register(new InvestigationContext(incidentId, A.minus(Duration.ofMinutes(60)),
                A.plus(Duration.ofMinutes(10)), A.plus(Duration.ofMinutes(3)), "0".repeat(32),
                "ev-" + incidentId + "-1", A, 15));
        registry.find(incidentId).orElseThrow().accepting().set(true);
    }

    @Test
    void metricStepKeepsAtMost300Points() {
        Duration min = Duration.ofSeconds(15);
        assertThat(ObservabilityTools.metricStep(Duration.ofMinutes(70), min, 300)).isEqualTo(Duration.ofSeconds(15));
        assertThat(ObservabilityTools.metricStep(Duration.ofSeconds(1), min, 300)).isEqualTo(Duration.ofSeconds(15));
        assertThat(ObservabilityTools.metricStep(Duration.ofHours(6), min, 300)).isEqualTo(Duration.ofSeconds(73));
        assertThat(ObservabilityTools.metricStep(Duration.ofSeconds(299 * 20L).plusMillis(1), min, 300))
                .isEqualTo(Duration.ofSeconds(21));
        for (long seconds : new long[] {1, 4485, 4486, 8970, 21_600, 86_400, 299 * 73L + 1}) {
            Duration span = Duration.ofSeconds(seconds);
            Duration step = ObservabilityTools.metricStep(span, min, 300);
            assertThat(span.dividedBy(step) + 1).as("points for %s", span).isLessThanOrEqualTo(300);
        }
    }

    @Test
    void getMetricStoresMetricEvidenceWithChangePoint() throws Exception {
        JsonNode json = mapper.readTree(tools.getMetric(incidentId, "checkout-api", ERROR_RATIO_QUERY, START, END));

        assertThat(json.get("evidenceId").asText()).isEqualTo("ev-" + incidentId + "-1");
        assertThat(json.get("step").asText()).isEqualTo("PT15S");
        assertThat(json.get("changePointAt").asText()).isEqualTo("2026-11-23T14:38:00Z");
        assertThat(json.get("clamped").asBoolean()).isFalse();
        Evidence ev = only();
        assertThat(ev.type()).isEqualTo(EvidenceType.METRIC);
        assertThat(ev.observedAt()).isEqualTo(Instant.parse("2026-11-23T14:38:00Z"));
        assertThat(ev.citation()).contains(ERROR_RATIO_QUERY);
    }

    @Test
    void searchLogsReturnsMatchCountAndTopMessage() throws Exception {
        JsonNode json = mapper.readTree(tools.searchLogs(incidentId, "checkout-api",
                "{service=\"checkout-api\"} |= \"PaymentGatewayTimeoutException\"", START, END));

        assertThat(json.get("matchCount").asInt()).isEqualTo(214);
        assertThat(json.get("topMessages").get(0).get("message").asText()).startsWith("PaymentGatewayTimeoutException");
        assertThat(json.get("firstSeen").asText()).isEqualTo("2026-11-23T14:38:00Z");
        assertThat(only().type()).isEqualTo(EvidenceType.LOG);
    }

    @Test
    void findProblemTracesReportsFailingProviderSpan() throws Exception {
        JsonNode json = mapper.readTree(tools.findProblemTraces(incidentId, "checkout-api", START, END));

        assertThat(json.get("errorTraceCount").asInt()).isPositive();
        assertThat(json.get("topFailingSpans").findValuesAsText("peerService")).contains("payment-provider");
        assertThat(json.get("exampleTraceIds").size()).isEqualTo(3);
        assertThat(only().type()).isEqualTo(EvidenceType.TRACE);
    }

    @Test
    void getRecentChangesStoresOneDeploymentEvidencePerChange() throws Exception {
        JsonNode json = mapper.readTree(tools.getRecentChanges(incidentId, "checkout-api", 24));

        assertThat(json.get("changes").size()).isEqualTo(1);
        JsonNode change = json.get("changes").get(0);
        assertThat(change.get("version").asText()).isEqualTo("v2.14.3");
        assertThat(change.get("changedFiles").size()).isEqualTo(2);
        Evidence ev = only();
        assertThat(change.get("evidenceId").asText()).isEqualTo(ev.id());
        assertThat(ev.type()).isEqualTo(EvidenceType.DEPLOYMENT);
        assertThat(ev.observedAt()).isEqualTo(A.minus(Duration.ofMinutes(14)));
        assertThat(ev.citation()).isEqualTo("https://github.com/example/checkout-api/pull/1423");
        assertThat(ev.headline()).isEqualTo("checkout-api v2.14.3 deployed by dev-alice");
    }

    @Test
    void findRunbookStoresRunbookEvidenceWithSteps() throws Exception {
        JsonNode json = mapper.readTree(tools.findRunbook(incidentId, "payment-gateway", "timeouts"));

        assertThat(json.get("title").asText()).isEqualTo("Payment gateway degradation");
        assertThat(json.get("service").asText()).isEqualTo("payment-gateway");
        assertThat(json.get("steps").size()).isBetween(1, 10);
        Evidence ev = only();
        assertThat(json.get("evidenceId").asText()).isEqualTo(ev.id());
        assertThat(ev.type()).isEqualTo(EvidenceType.RUNBOOK);
        assertThat(ev.citation()).isEqualTo("runbooks/payment-gateway-degradation.md");
    }

    @Test
    void findRunbookWithoutMatchReturnsNotFound() throws Exception {
        JsonNode json = mapper.readTree(tools.findRunbook(incidentId, "payment-provider", "disk full"));

        assertThat(json.get("found").asBoolean()).isFalse();
        assertThat(repository.findByIncident(incidentId)).isEmpty();
    }

    @Test
    void unparseableTimeGivesErrorResultAndNoEvidence() throws Exception {
        JsonNode json = mapper.readTree(tools.getMetric(incidentId, "checkout-api", ERROR_RATIO_QUERY,
                "yesterday", END));

        assertThat(json.get("error").asText()).isEqualTo("start is not an ISO-8601 instant");
        assertThat(json.get("hint").asText()).contains("ISO-8601");
        assertThat(mapper.readTree(tools.searchLogs(incidentId, "checkout-api", "x", END, START))
                .get("error").asText()).isEqualTo("start must be before end");
        assertThat(repository.findByIncident(incidentId)).isEmpty();
    }

    @Test
    void offsetDateTimeIsAccepted() throws Exception {
        JsonNode json = mapper.readTree(tools.findProblemTraces(incidentId, "checkout-api",
                "2026-11-23T19:10:00+05:30", "2026-11-23T20:20:00+05:30"));

        assertThat(json.get("appliedStart").asText()).isEqualTo(START);
    }

    @Test
    void clientExceptionGivesErrorResultAndNoEvidence() throws Exception {
        // The guard rejects every argument the mock clients would throw on, so use a failing log client.
        LogClient failing = (service, logql, start, end, limit) -> {
            throw new IllegalStateException("log backend unavailable");
        };
        ObservabilityTools withFailingLogs = new ObservabilityTools(guard, evidenceService, metrics, failing,
                traces, changes, runbooks, metricSummarizer, logSummarizer, traceSummarizer, mapper, properties,
                clock, new NoOpAuditService(), new InvestigationObservability(ObservationRegistry.NOOP),
                new InvestigatorMetrics(new SimpleMeterRegistry()), rateLimiter);

        JsonNode json = mapper.readTree(withFailingLogs.searchLogs(incidentId, "checkout-api", "x", START, END));

        assertThat(json.get("error").asText()).isEqualTo(ObservabilityTools.INTEGRATION_FAILED);
        assertThat(json.get("hint").asText()).isEqualTo(ObservabilityTools.INTEGRATION_HINT);
        assertThat(repository.findByIncident(incidentId)).isEmpty();
    }

    @Test
    void emptyIntegrationBucketRejectsTheCallWithoutCallingTheClientAndCountsIt() throws Exception {
        RateLimiter oneLogCall = new LocalRateLimiter(new RateLimitProperties(Map.of("logs", 1), 20));
        AtomicInteger clientCalls = new AtomicInteger();
        LogClient counting = (service, logql, start, end, limit) -> {
            clientCalls.incrementAndGet();
            return new LogSearchResult(List.of(), false);
        };
        ObservabilityTools limited = new ObservabilityTools(guard, evidenceService, metrics, counting,
                traces, changes, runbooks, metricSummarizer, logSummarizer, traceSummarizer, mapper, properties,
                clock, new NoOpAuditService(), new InvestigationObservability(ObservationRegistry.NOOP),
                new InvestigatorMetrics(new SimpleMeterRegistry()), oneLogCall);

        limited.searchLogs(incidentId, "checkout-api", "{service=\"checkout-api\"}", START, END);
        JsonNode json = mapper.readTree(limited.searchLogs(incidentId, "checkout-api",
                "{service=\"checkout-api\"}", START, END));

        assertThat(json.get("error").asText()).isEqualTo("rate limit exceeded for logs");
        assertThat(json.get("hint").asText()).isEqualTo(ObservabilityTools.RATE_LIMIT_HINT);
        assertThat(clientCalls).hasValue(1);
        assertThat(registry.find(incidentId).orElseThrow().used()).hasValue(2);
    }

    @Test
    void multiSeriesPrometheusResultTellsTheModelToAggregate() throws Exception {
        JsonNode twoSeries = mapper.readTree("""
                {"status":"success","data":{"resultType":"matrix","result":[
                  {"metric":{"status":"500"},"values":[[1795963200,"1"]]},
                  {"metric":{"status":"503"},"values":[[1795963200,"2"]]}]}}""");
        MetricsClient prometheus = (service, promql, start, end, step) ->
                PrometheusMetricsClient.parse(twoSeries, promql, step, 300);
        ObservabilityTools withPrometheus = new ObservabilityTools(guard, evidenceService, prometheus,
                (service, logql, start, end, limit) -> { throw new AssertionError("not called"); },
                traces, changes, runbooks, metricSummarizer, logSummarizer, traceSummarizer, mapper, properties,
                clock, new NoOpAuditService(), new InvestigationObservability(ObservationRegistry.NOOP),
                new InvestigatorMetrics(new SimpleMeterRegistry()), rateLimiter);

        JsonNode json = mapper.readTree(withPrometheus.getMetric(incidentId, "checkout-api",
                "http_server_requests_seconds_count{service=\"checkout-api\"}", START, END));

        assertThat(json.get("error").asText()).isEqualTo(ObservabilityTools.INTEGRATION_FAILED);
        assertThat(json.get("hint").asText()).isEqualTo(PrometheusMetricsClient.SINGLE_SERIES_HINT)
                .contains("aggregate to a single series with sum(...)");
        assertThat(repository.findByIncident(incidentId)).isEmpty();
    }

    @Test
    void getMetricRejectsCrossServiceAndOffsetQueriesWithoutCallingClient() throws Exception {
        JsonNode crossService = mapper.readTree(tools.getMetric(incidentId, "checkout-api",
                "sum(rate(http_server_requests_seconds_count{service=\"payment-gateway\"}[5m]))", START, END));
        assertThat(crossService.get("error").asText()).isEqualTo(PromqlScopeValidator.UNSCOPED_ERROR);

        JsonNode offsetQuery = mapper.readTree(tools.getMetric(incidentId, "checkout-api",
                "sum(rate(http_server_requests_seconds_count{service=\"checkout-api\"}[5m] offset 7d))", START, END));
        assertThat(offsetQuery.get("error").asText()).isEqualTo(PromqlScopeValidator.TIME_MODIFIER_ERROR);

        assertThat(repository.findByIncident(incidentId)).isEmpty();
    }

    @Test
    void unknownInvestigationIsRejected() throws Exception {
        JsonNode json = mapper.readTree(tools.getRecentChanges("inc-000000000000", "checkout-api", 24));

        assertThat(json.get("error").asText()).isEqualTo(ToolGuard.NOT_RUNNING);
    }

    private Evidence only() {
        List<Evidence> stored = repository.findByIncident(incidentId);
        assertThat(stored).hasSize(1);
        return stored.get(0);
    }
}
