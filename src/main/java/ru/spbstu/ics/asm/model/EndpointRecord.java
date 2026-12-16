package ru.spbstu.ics.asm.model;

import java.util.List;

public record EndpointRecord(
        String id,
        List<String> httpMethods,
        List<String> paths,
        String controllerClass,
        String handlerMethod,
        List<AnnotationInfo> methodAnnotations,
        List<String> effectiveMethodAuth,
        List<FilterRuleRecord> matchedFilterRules,
        RiskAssessment risk
) {}