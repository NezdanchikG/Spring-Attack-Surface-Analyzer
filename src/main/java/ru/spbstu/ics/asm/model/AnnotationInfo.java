package ru.spbstu.ics.asm.model;

import java.util.List;
import java.util.Map;

public record AnnotationInfo(
        String descriptor,
        String className,
        Map<String, Object> attributes,
        List<AnnotationInfo> metaAnnotations
) {}
