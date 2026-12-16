package ru.spbstu.ics.asm.model;

import java.util.List;

public record FilterRuleRecord(
        String configClass,
        String configMethod,
        String mechanism,
        List<String> pathPatterns,
        String httpMethod,
        String accessDirective,
        String accessExpression,
        int callDepth,
        boolean viaLambda,
        List<String> callChain
) {}
