package ru.spbstu.ics.asm.model;

import java.util.List;

public record AnalysisReport(
        String targetJar,
        int appClassesCount,
        int indexedLibClassesCount,
        int filterRulesCount,
        List<FilterRuleRecord> securityRules,
        int endpointsCount,
        List<EndpointRecord> endpoints
) {}