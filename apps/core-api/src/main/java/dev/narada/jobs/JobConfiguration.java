package dev.narada.jobs;

import dev.narada.evidence.EvidenceGateway;
import dev.narada.identity.AuditService;
import java.net.URI;
import javax.sql.DataSource;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class JobConfiguration {
    @Bean
    JobStore jobStore(DataSource dataSource) {
        return new JobStore(dataSource);
    }

    @Bean
    InvestigationClient investigationClient(
            EvidenceGateway gateway,
            @Value("${agentlens.internal.intelligence-url:http://127.0.0.1:8000/internal/v1/investigations}") String url,
            @Value("${agentlens.internal.bearer-secret:}") String secret) {
        if (secret == null || secret.isBlank()) {
            return (lease, job) -> {
                throw new PythonFixtureClient.ExecutionFailure(false);
            };
        }
        return new PythonFixtureClient(URI.create(url), secret, gateway);
    }

    @Bean
    InvestigationDispatcher investigationDispatcher(
            JobStore jobs,
            InvestigationClient client,
            AuditService audit,
            EvidenceGateway gateway,
            @Value("${agentlens.rabbit.enabled:false}") boolean rabbitEnabled,
            @Value("${agentlens.rabbit.host:127.0.0.1}") String host,
            @Value("${agentlens.rabbit.port:5672}") int port,
            @Value("${agentlens.rabbit.username:narada}") String user,
            @Value("${agentlens.rabbit.password:}") String password,
            @Value("${agentlens.rabbit.vhost:/}") String vhost) {
        RabbitTransport pub = rabbitEnabled ? new RabbitTransport(host, port, user, password, vhost) : null;
        RabbitTransport sub = rabbitEnabled ? new RabbitTransport(host, port, user, password, vhost) : null;
        return new InvestigationDispatcher(jobs, client, audit, gateway, pub, sub, rabbitEnabled);
    }
}
