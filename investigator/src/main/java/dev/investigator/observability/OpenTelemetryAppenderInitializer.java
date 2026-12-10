package dev.investigator.observability;

import io.opentelemetry.api.OpenTelemetry;
import io.opentelemetry.instrumentation.logback.appender.v1_0.OpenTelemetryAppender;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.SmartInitializingSingleton;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

/**
 * Installs Spring Boot's auto-configured {@link OpenTelemetry} SDK on the Logback
 * {@link OpenTelemetryAppender} in the {@code real} profile so logs carry active span context to OTLP.
 */
@Component
@Profile("real")
public class OpenTelemetryAppenderInitializer implements SmartInitializingSingleton {

    private final ObjectProvider<OpenTelemetry> openTelemetry;

    public OpenTelemetryAppenderInitializer(ObjectProvider<OpenTelemetry> openTelemetry) {
        this.openTelemetry = openTelemetry;
    }

    @Override
    public void afterSingletonsInstantiated() {
        openTelemetry.ifAvailable(OpenTelemetryAppender::install);
    }
}
