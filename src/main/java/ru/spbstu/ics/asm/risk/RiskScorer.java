package ru.spbstu.ics.asm.risk;

import ru.spbstu.ics.asm.model.EndpointRecord;
import ru.spbstu.ics.asm.model.FilterRuleRecord;
import ru.spbstu.ics.asm.model.RiskAssessment;

import java.util.ArrayList;
import java.util.List;

public class RiskScorer {

    public RiskAssessment assess(EndpointRecord ep) {
        int score = 0;
        List<String> factors = new ArrayList<>();

        boolean hasMethodAuth = !ep.effectiveMethodAuth().isEmpty();
        boolean hasMetaAuth = ep.effectiveMethodAuth().stream()
                .anyMatch(s -> s.contains("[via @"));

        boolean hasPermitAll = false;
        boolean hasRestrictiveFilter = false;
        boolean hasDenyAll = false;

        for (FilterRuleRecord rule : ep.matchedFilterRules()) {
            switch (rule.accessDirective()) {
                case "permitAll" -> hasPermitAll = true;
                case "denyAll" -> {
                    hasDenyAll = true;
                    hasRestrictiveFilter = true;
                }
                case "authenticated", "fullyAuthenticated", "hasRole", "hasAnyRole",
                     "hasAuthority", "hasAnyAuthority", "access" -> hasRestrictiveFilter = true;
                default -> {
                }
            }
        }

        boolean isSensitiveMethod = ep.httpMethods().stream()
                .anyMatch(m -> m.equals("POST") || m.equals("PUT") || m.equals("DELETE") || m.equals("PATCH"));

        boolean isPublicAuthRoute = hasPermitAll && ep.paths().stream().anyMatch(p -> {
            String lower = p.toLowerCase();
            return lower.contains("/auth/")
                    || lower.endsWith("/signin")
                    || lower.endsWith("/signup")
                    || lower.endsWith("/login")
                    || lower.endsWith("/register")
                    || lower.endsWith("/refresh")
                    || lower.endsWith("/logout")
                    || lower.contains("checkusernameavailability")
                    || lower.contains("checkemailavailability");
        });

        if (isPublicAuthRoute) {
            factors.add("PUBLIC_AUTH_ENDPOINT");
            score += 15; // штатный открытый вход/регистрация/проверка
        } else {
            if (!hasMethodAuth) {
                score += 20;
                factors.add("NO_METHOD_AUTH");
            }
            if (hasPermitAll) {
                score += 25;
                factors.add("FILTER_PERMIT_ALL_MATCHED");
            }
            if (hasPermitAll && hasRestrictiveFilter) {
                score += 15;
                factors.add("MIXED_PERMISSIVE_AND_RESTRICTIVE_FILTERS");
            }
            if (isSensitiveMethod && (!hasMethodAuth || hasPermitAll)) {
                score += 10;
                factors.add("SENSITIVE_HTTP_METHOD_EXPOSURE");
            }
        }

        if (hasMetaAuth) {
            score += 10;
            factors.add("CUSTOM_META_ANNOTATION_USED");
        }
        if (hasDenyAll) {
            score += 15;
            factors.add("FILTER_DENY_ALL_MATCHED");
        }
        if (hasPermitAll && hasMethodAuth) {
            score += 20;
            factors.add("CONFLICTING_FILTER_AND_METHOD_AUTH");
        }

        String level = toLevel(score);
        return new RiskAssessment(score, level, factors);
    }

    private static String toLevel(int score) {
        if (score >= 75) {
            return "CRITICAL";
        }
        if (score >= 50) {
            return "HIGH";
        }
        if (score >= 25) {
            return "MEDIUM";
        }
        return "LOW";
    }
}