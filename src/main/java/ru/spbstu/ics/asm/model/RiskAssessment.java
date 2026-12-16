package ru.spbstu.ics.asm.model;

import java.util.List;

public record RiskAssessment(
        int score,
        String level,
        List<String> factors
) {}