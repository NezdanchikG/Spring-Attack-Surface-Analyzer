package ru.spbstu.ics.asm.security;

import org.objectweb.asm.Handle;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.*;
import ru.spbstu.ics.asm.extractor.FatJarBytecodeIndex;
import ru.spbstu.ics.asm.model.EndpointRecord;
import ru.spbstu.ics.asm.model.FilterRuleRecord;

import java.io.IOException;
import java.util.*;
import java.util.regex.Pattern;

public class SecurityChainAnalyzer {

    private static final String SECURITY_FILTER_CHAIN_DESC =
            "Lorg/springframework/security/web/SecurityFilterChain;";
    private static final String HTTP_SECURITY_INTERNAL =
            "org/springframework/security/config/annotation/web/builders/HttpSecurity";
    private static final String WEB_SECURITY_ADAPTER_INTERNAL =
            "org/springframework/security/config/annotation/web/configuration/WebSecurityConfigurerAdapter";

    private static final Set<String> MATCHER_METHODS = Set.of(
            "requestMatchers", "antMatchers", "mvcMatchers", "regexMatchers"
    );

    private static final Set<String> ACCESS_METHODS = Set.of(
            "permitAll", "denyAll", "authenticated", "fullyAuthenticated", "rememberMe",
            "anonymous", "hasRole", "hasAnyRole", "hasAuthority", "hasAnyAuthority", "access"
    );

    private final FatJarBytecodeIndex bytecodeIndex;
    private final int maxCallDepth;

    public SecurityChainAnalyzer(FatJarBytecodeIndex bytecodeIndex, int maxCallDepth) {
        this.bytecodeIndex = bytecodeIndex;
        this.maxCallDepth = maxCallDepth;
    }

    public SecurityChainAnalyzer(FatJarBytecodeIndex bytecodeIndex) {
        this(bytecodeIndex, 6);
    }

    public List<FilterRuleRecord> extractFilterRules() throws IOException {
        List<FilterRuleRecord> allRules = new ArrayList<>();

        for (ClassNode classNode : bytecodeIndex.getAppClassNodes()) {
            boolean extendsWebSecurityAdapter = WEB_SECURITY_ADAPTER_INTERNAL.equals(classNode.superName);

            for (MethodNode method : classNode.methods) {
                if (method.name.startsWith("<")) {
                    continue;
                }
                boolean isFilterChainBean = method.desc.endsWith(")" + SECURITY_FILTER_CHAIN_DESC);
                boolean isLegacyConfigure = extendsWebSecurityAdapter
                        && "configure".equals(method.name)
                        && method.desc.contains(HTTP_SECURITY_INTERNAL);

                if (isFilterChainBean || isLegacyConfigure) {
                    String mechanism = isFilterChainBean
                            ? "SecurityFilterChain"
                            : "WebSecurityConfigurerAdapter";
                    List<String> chain = List.of(classNode.name.replace('/', '.') + "#" + method.name);
                    analyzeMethodBytecode(
                            classNode,
                            method,
                            mechanism,
                            1,
                            false,
                            chain,
                            new HashSet<>(),
                            allRules
                    );
                }
            }
        }
        return allRules;
    }

    public List<EndpointRecord> bindRulesToEndpoints(
            List<EndpointRecord> endpoints,
            List<FilterRuleRecord> rules
    ) {
        List<EndpointRecord> bound = new ArrayList<>(endpoints.size());
        for (EndpointRecord ep : endpoints) {
            List<FilterRuleRecord> matched = new ArrayList<>();
            boolean hasSpecificRule = false;

            for (FilterRuleRecord rule : rules) {
                if (!ruleMatchesEndpoint(rule, ep)) {
                    continue;
                }
                boolean isCatchAll = rule.pathPatterns().size() == 1
                        && ("/**".equals(rule.pathPatterns().get(0))
                        || "/** (implicit)".equals(rule.pathPatterns().get(0)));

                // Если уже есть конкретное правило (не /**) и текущее — лишь общий fallback /**
                // из того же конфигуратора/метода, пропускаем его как штатный хвост цепочки
                if (hasSpecificRule && isCatchAll && !matched.isEmpty()) {
                    FilterRuleRecord first = matched.get(0);
                    boolean sameSource = first.configClass().equals(rule.configClass())
                            && first.configMethod().equals(rule.configMethod());
                    if (sameSource && !"denyAll".equals(rule.accessDirective())) {
                        continue;
                    }
                }

                matched.add(rule);
                if (!isCatchAll) {
                    hasSpecificRule = true;
                }
            }

            bound.add(new EndpointRecord(
                    ep.id(),
                    ep.httpMethods(),
                    ep.paths(),
                    ep.controllerClass(),
                    ep.handlerMethod(),
                    ep.methodAnnotations(),
                    ep.effectiveMethodAuth(),
                    matched,
                    ep.risk()
            ));
        }
        return bound;
    }

    private void analyzeMethodBytecode(
            ClassNode currentClass,
            MethodNode method,
            String mechanism,
            int depth,
            boolean viaLambda,
            List<String> callChain,
            Set<String> visitedMethods,
            List<FilterRuleRecord> sink
    ) throws IOException {
        if (depth > maxCallDepth || method.instructions == null) {
            return;
        }
        String visitKey = currentClass.name + "#" + method.name + method.desc;
        if (!visitedMethods.add(visitKey)) {
            return;
        }

        List<String> stringPool = new ArrayList<>();
        String pendingHttpMethod = null;
        List<String> currentPatterns = new ArrayList<>();
        boolean anyRequestScope = false;

        for (AbstractInsnNode insn : method.instructions) {
            if (insn instanceof LdcInsnNode ldc && ldc.cst instanceof String s) {
                stringPool.add(s);
            } else if (insn instanceof FieldInsnNode fieldInsn
                    && fieldInsn.getOpcode() == Opcodes.GETSTATIC
                    && "org/springframework/http/HttpMethod".equals(fieldInsn.owner)) {
                pendingHttpMethod = fieldInsn.name;
            } else if (insn instanceof MethodInsnNode call) {
                String mName = call.name;

                if ("anyRequest".equals(mName)) {
                    anyRequestScope = true;
                    currentPatterns = new ArrayList<>(List.of("/**"));
                    pendingHttpMethod = null;
                    stringPool.clear();
                } else if (MATCHER_METHODS.contains(mName)) {
                    anyRequestScope = false;
                    if (!stringPool.isEmpty()) {
                        currentPatterns = new ArrayList<>(stringPool);
                    } else {
                        currentPatterns = new ArrayList<>(List.of("<dynamic>"));
                    }
                    stringPool.clear();
                } else if (ACCESS_METHODS.contains(mName)) {
                    String expr = stringPool.isEmpty() ? null : String.join(", ", stringPool);
                    List<String> patterns = currentPatterns.isEmpty()
                            ? (anyRequestScope ? List.of("/**") : List.of("/** (implicit)"))
                            : List.copyOf(currentPatterns);

                    sink.add(new FilterRuleRecord(
                            currentClass.name.replace('/', '.'),
                            method.name,
                            mechanism,
                            patterns,
                            pendingHttpMethod,
                            mName,
                            expr,
                            depth,
                            viaLambda,
                            callChain
                    ));

                    stringPool.clear();
                    pendingHttpMethod = null;
                    currentPatterns = new ArrayList<>();
                    anyRequestScope = false;
                }


                else {
                    ClassNode targetClass = bytecodeIndex.getAppClassNode(call.owner);
                    if (targetClass != null) {
                        MethodNode targetMethod = findMethod(targetClass, call.name, call.desc);
                        if (targetMethod != null) {
                            List<String> nextChain = new ArrayList<>(callChain);
                            nextChain.add(targetClass.name.replace('/', '.') + "#" + targetMethod.name);
                            analyzeMethodBytecode(
                                    targetClass,
                                    targetMethod,
                                    mechanism,
                                    depth + 1,
                                    viaLambda,
                                    nextChain,
                                    new HashSet<>(visitedMethods),
                                    sink
                            );
                        }
                    }
                }
            } else if (insn instanceof InvokeDynamicInsnNode indy && indy.bsmArgs != null) {
                for (Object bsmArg : indy.bsmArgs) {
                    if (bsmArg instanceof Handle handle) {
                        ClassNode lambdaOwner = bytecodeIndex.getAppClassNode(handle.getOwner());
                        if (lambdaOwner != null) {
                            MethodNode lambdaMethod = findMethod(lambdaOwner, handle.getName(), handle.getDesc());
                            if (lambdaMethod != null) {
                                List<String> nextChain = new ArrayList<>(callChain);
                                nextChain.add(lambdaOwner.name.replace('/', '.') + "#" + lambdaMethod.name);
                                analyzeMethodBytecode(
                                        lambdaOwner,
                                        lambdaMethod,
                                        mechanism,
                                        depth + 1,
                                        true,
                                        nextChain,
                                        new HashSet<>(visitedMethods),
                                        sink
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    private static MethodNode findMethod(ClassNode owner, String name, String desc) {
        if (owner.methods == null) {
            return null;
        }
        for (MethodNode m : owner.methods) {
            if (m.name.equals(name) && m.desc.equals(desc)) {
                return m;
            }
        }
        return null;
    }

    private static boolean ruleMatchesEndpoint(FilterRuleRecord rule, EndpointRecord ep) {
        if (rule.httpMethod() != null && !ep.httpMethods().contains("ANY")) {
            if (!ep.httpMethods().contains(rule.httpMethod())) {
                return false;
            }
        }
        for (String epPath : ep.paths()) {
            for (String pattern : rule.pathPatterns()) {
                if (antPathMatches(pattern, epPath)) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean antPathMatches(String pattern, String path) {
        if ("/**".equals(pattern) || "/** (implicit)".equals(pattern) || "*".equals(pattern)) {
            return true;
        }
        if ("/".equals(pattern)) {
            return "/".equals(path);
        }
        if (pattern.endsWith("/**")) {
            String prefix = pattern.substring(0, pattern.length() - 3);
            return path.equals(prefix) || path.startsWith(prefix + "/");
        }
        if (pattern.endsWith("/*")) {
            String prefix = pattern.substring(0, pattern.length() - 2);
            if (!path.startsWith(prefix + "/")) {
                return false;
            }
            String rest = path.substring(prefix.length() + 1);
            return !rest.contains("/");
        }
        String normPattern = collapseBracesToStar(pattern);
        if (normPattern.indexOf('*') >= 0) {
            StringBuilder regex = new StringBuilder();
            regex.append('^');
            for (int i = 0; i < normPattern.length(); i++) {
                char c = normPattern.charAt(i);
                if (c == '*') {
                    regex.append("[^/]+");
                } else {
                    regex.append(Pattern.quote(String.valueOf(c)));
                }
            }
            regex.append('$');
            return path.matches(regex.toString());
        }
        return pattern.equals(path);
    }

    private static String collapseBracesToStar(String s) {
        StringBuilder sb = new StringBuilder(s.length());
        int i = 0;
        while (i < s.length()) {
            char c = s.charAt(i);
            if (c == 123) {
                int close = s.indexOf(125, i + 1);
                if (close > i) {
                    sb.append('*');
                    i = close + 1;
                    continue;
                }
            }
            sb.append(c);
            i++;
        }
        return sb.toString();
    }
    }
