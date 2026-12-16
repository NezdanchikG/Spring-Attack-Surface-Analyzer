package ru.spbstu.ics.asm.extractor;

import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AnnotationNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodNode;
import ru.spbstu.ics.asm.model.AnnotationInfo;
import ru.spbstu.ics.asm.model.EndpointRecord;

import java.io.IOException;
import java.util.*;

public class EndpointAnnotationExtractor {

    private static final Set<String> CONTROLLER_ANNOTATIONS = Set.of(
            "Lorg/springframework/web/bind/annotation/RestController;",
            "Lorg/springframework/stereotype/Controller;"
    );

    private static final Map<String, List<String>> MAPPING_TO_METHODS = Map.of(
            "Lorg/springframework/web/bind/annotation/GetMapping;", List.of("GET"),
            "Lorg/springframework/web/bind/annotation/PostMapping;", List.of("POST"),
            "Lorg/springframework/web/bind/annotation/PutMapping;", List.of("PUT"),
            "Lorg/springframework/web/bind/annotation/DeleteMapping;", List.of("DELETE"),
            "Lorg/springframework/web/bind/annotation/PatchMapping;", List.of("PATCH"),
            "Lorg/springframework/web/bind/annotation/RequestMapping;", List.of()
    );

    private static final Set<String> AUTH_ANNOTATIONS = Set.of(
            "Lorg/springframework/security/access/prepost/PreAuthorize;",
            "Lorg/springframework/security/access/prepost/PostAuthorize;",
            "Lorg/springframework/security/access/annotation/Secured;",
            "Ljakarta/annotation/security/RolesAllowed;",
            "Ljavax/annotation/security/RolesAllowed;"
    );

    private final FatJarBytecodeIndex bytecodeIndex;

    public EndpointAnnotationExtractor(FatJarBytecodeIndex bytecodeIndex) {
        this.bytecodeIndex = bytecodeIndex;
    }

    public List<EndpointRecord> extractEndpoints() throws IOException {
        List<EndpointRecord> endpoints = new ArrayList<>();
        int counter = 1;

        for (ClassNode classNode : bytecodeIndex.getAppClassNodes()) {
            if (!hasAnyAnnotation(classNode.visibleAnnotations, CONTROLLER_ANNOTATIONS)) {
                continue;
            }

            List<String> classPaths = extractPathsFromAnnotations(classNode.visibleAnnotations);
            if (classPaths.isEmpty()) {
                classPaths = List.of("");
            }

            List<AnnotationInfo> classAnnotations = new ArrayList<>();
            if (classNode.visibleAnnotations != null) {
                for (AnnotationNode ann : classNode.visibleAnnotations) {
                    classAnnotations.add(resolveAnnotationTree(ann, new HashSet<>()));
                }
            }
            List<String> classAuth = collectEffectiveAuth(classAnnotations, null);

            for (MethodNode methodNode : classNode.methods) {
                MappingSpec methodSpec = extractMappingSpec(methodNode.visibleAnnotations);
                if (methodSpec == null) {
                    continue;
                }

                List<String> methodPaths = methodSpec.paths().isEmpty() ? List.of("") : methodSpec.paths();
                List<String> combinedPaths = combinePaths(classPaths, methodPaths);
                List<String> httpMethods = methodSpec.httpMethods().isEmpty()
                        ? List.of("ANY")
                        : methodSpec.httpMethods();

                List<AnnotationInfo> resolvedAnnotations = new ArrayList<>();
                if (methodNode.visibleAnnotations != null) {
                    for (AnnotationNode ann : methodNode.visibleAnnotations) {
                        resolvedAnnotations.add(resolveAnnotationTree(ann, new HashSet<>()));
                    }
                }

                List<String> effectiveAuth = collectEffectiveAuth(resolvedAnnotations, null);

                if (effectiveAuth.isEmpty() && !classAuth.isEmpty()) {
                    for (String auth : classAuth) {
                        effectiveAuth.add(auth + " [class]");
                    }
                }

                endpoints.add(new EndpointRecord(
                        String.format("EP-%03d", counter++),
                        httpMethods,
                        combinedPaths,
                        classNode.name.replace('/', '.'),
                        methodNode.name + methodNode.desc,
                        resolvedAnnotations,
                        effectiveAuth,
                        List.of(),
                        null
                ));
            }
        }
        return endpoints;
    }

    private AnnotationInfo resolveAnnotationTree(AnnotationNode annNode, Set<String> visitedDescriptors)
            throws IOException {
        String desc = annNode.desc;
        String className = Type.getType(desc).getClassName();
        Map<String, Object> attrs = parseAnnotationValues(annNode.values);

        List<AnnotationInfo> metaList = new ArrayList<>();
        if (!isIgnoredMetaAnnotation(desc) && visitedDescriptors.add(desc)) {
            String internalName = Type.getType(desc).getInternalName();
            ClassNode annClassNode = bytecodeIndex.getClassNode(internalName);
            if (annClassNode != null && annClassNode.visibleAnnotations != null) {
                for (AnnotationNode metaAnn : annClassNode.visibleAnnotations) {
                    if (!isIgnoredMetaAnnotation(metaAnn.desc)) {
                        metaList.add(resolveAnnotationTree(metaAnn, new HashSet<>(visitedDescriptors)));
                    }
                }
            }
        }

        return new AnnotationInfo(desc, className, attrs, metaList);
    }

    private List<String> collectEffectiveAuth(List<AnnotationInfo> annotations, String viaMeta) {
        List<String> found = new ArrayList<>();

        for (AnnotationInfo info : annotations) {
            if (AUTH_ANNOTATIONS.contains(info.descriptor())) {
                String simpleName = info.className().substring(info.className().lastIndexOf('.') + 1);
                String val = info.attributes().containsKey("value")
                        ? String.valueOf(info.attributes().get("value"))
                        : info.attributes().toString();
                String entry = "@" + simpleName + "(" + val + ")";
                if (viaMeta != null) {
                    entry += " [via " + viaMeta + "]";
                }
                found.add(entry);
            }
            String nextVia = info.metaAnnotations().isEmpty()
                    ? viaMeta
                    : "@" + info.className().substring(info.className().lastIndexOf('.') + 1);
            found.addAll(collectEffectiveAuth(info.metaAnnotations(), nextVia));
        }
        return found;
    }

    private MappingSpec extractMappingSpec(List<AnnotationNode> annotations) {
        if (annotations == null) {
            return null;
        }
        for (AnnotationNode ann : annotations) {
            if (MAPPING_TO_METHODS.containsKey(ann.desc)) {
                Map<String, Object> attrs = parseAnnotationValues(ann.values);
                List<String> paths = extractStringList(attrs, "path");
                if (paths.isEmpty()) {
                    paths = extractStringList(attrs, "value");
                }
                List<String> methods = new ArrayList<>(MAPPING_TO_METHODS.get(ann.desc));
                if (methods.isEmpty()) {
                    methods = extractHttpMethods(attrs.get("method"));
                }
                return new MappingSpec(paths, methods);
            }
        }
        return null;
    }

    private List<String> extractPathsFromAnnotations(List<AnnotationNode> annotations) {
        if (annotations == null) {
            return List.of();
        }
        for (AnnotationNode ann : annotations) {
            if ("Lorg/springframework/web/bind/annotation/RequestMapping;".equals(ann.desc)) {
                Map<String, Object> attrs = parseAnnotationValues(ann.values);
                List<String> paths = extractStringList(attrs, "path");
                return paths.isEmpty() ? extractStringList(attrs, "value") : paths;
            }
        }
        return List.of();
    }

    private static List<String> combinePaths(List<String> classPaths, List<String> methodPaths) {
        Set<String> result = new LinkedHashSet<>();
        for (String cp : classPaths) {
            for (String mp : methodPaths) {
                String normC = normalizeSegment(cp);
                String normM = normalizeSegment(mp);
                String combined = (normC + "/" + normM).replaceAll("//+", "/");
                if (!combined.startsWith("/")) {
                    combined = "/" + combined;
                }
                if (combined.length() > 1 && combined.endsWith("/")) {
                    combined = combined.substring(0, combined.length() - 1);
                }
                result.add(combined);
            }
        }
        return List.copyOf(result);
    }

    private static String normalizeSegment(String s) {
        return s == null ? "" : s.trim();
    }

    private static List<String> extractStringList(Map<String, Object> attrs, String key) {
        Object val = attrs.get(key);
        if (val == null) {
            return List.of();
        }
        if (val instanceof String str) {
            return str.isBlank() ? List.of() : List.of(str);
        }
        if (val instanceof List<?> list) {
            List<String> out = new ArrayList<>();
            for (Object item : list) {
                if (item != null && !item.toString().isBlank()) {
                    out.add(item.toString());
                }
            }
            return out;
        }
        return List.of(val.toString());
    }

    private static List<String> extractHttpMethods(Object methodAttr) {
        if (methodAttr == null) {
            return List.of();
        }
        List<String> out = new ArrayList<>();
        if (methodAttr instanceof String[] arr) {
            for (String s : arr) {
                out.add(s);
            }
        } else if (methodAttr instanceof List<?> list) {
            for (Object o : list) {
                out.add(extractEnumOrName(o));
            }
        } else {
            out.add(extractEnumOrName(methodAttr));
        }
        return out;
    }

    private static String extractEnumOrName(Object o) {
        if (o instanceof String[] arr && arr.length == 2) {
            return arr[1];
        }
        String s = String.valueOf(o);
        int lastDot = s.lastIndexOf('.');
        return lastDot >= 0 ? s.substring(lastDot + 1) : s;
    }


    private static Map<String, Object> parseAnnotationValues(List<Object> rawValues) {
        Map<String, Object> map = new LinkedHashMap<>();
        if (rawValues == null) {
            return map;
        }
        for (int i = 0; i + 1 < rawValues.size(); i += 2) {
            String key = String.valueOf(rawValues.get(i));
            Object val = rawValues.get(i + 1);
            map.put(key, normalizeValue(val));
        }
        return map;
    }

    private static Object normalizeValue(Object val) {
        if (val instanceof String[] enumVal && enumVal.length == 2) {
            return Type.getType(enumVal[0]).getClassName() + "." + enumVal[1];
        }
        if (val instanceof Type typeVal) {
            return typeVal.getClassName();
        }
        if (val instanceof List<?> list) {
            List<Object> converted = new ArrayList<>(list.size());
            for (Object item : list) {
                converted.add(normalizeValue(item));
            }
            return converted;
        }
        return val;
    }

    private static boolean hasAnyAnnotation(List<AnnotationNode> annotations, Set<String> targets) {
        if (annotations == null) {
            return false;
        }
        for (AnnotationNode ann : annotations) {
            if (targets.contains(ann.desc)) {
                return true;
            }
        }
        return false;
    }

    private static boolean isIgnoredMetaAnnotation(String desc) {
        return desc.startsWith("Ljava/lang/annotation/")
                || desc.startsWith("Lkotlin/")
                || desc.startsWith("Lorg/springframework/context/annotation/")
                || desc.startsWith("Lorg/springframework/stereotype/Indexed;")
                || desc.startsWith("Lorg/springframework/web/bind/annotation/");
    }


    private record MappingSpec(List<String> paths, List<String> httpMethods) {}
}
