package ru.spbstu.ics.asm;

import ru.spbstu.ics.asm.extractor.EndpointAnnotationExtractor;
import ru.spbstu.ics.asm.extractor.FatJarBytecodeIndex;
import ru.spbstu.ics.asm.model.AnalysisReport;
import ru.spbstu.ics.asm.model.EndpointRecord;
import ru.spbstu.ics.asm.model.FilterRuleRecord;
import ru.spbstu.ics.asm.model.RiskAssessment;
import ru.spbstu.ics.asm.report.JsonReportWriter;
import ru.spbstu.ics.asm.risk.RiskScorer;
import ru.spbstu.ics.asm.security.SecurityChainAnalyzer;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

public class Main {
    public static void main(String[] args) throws Exception {
        if (args.length == 0) {
            System.err.println("Usage: java -jar spring-attack-surface-analyzer-0.2.0-SNAPSHOT.jar <path-to-fat-jar> [output-json]");
            System.exit(1);
        }
        Path jarPath = Path.of(args[0]);
        FatJarBytecodeIndex index = new FatJarBytecodeIndex(jarPath);
        index.loadAppClasses();

        EndpointAnnotationExtractor extractor = new EndpointAnnotationExtractor(index);
        List<EndpointRecord> rawEndpoints = extractor.extractEndpoints();

        SecurityChainAnalyzer securityAnalyzer = new SecurityChainAnalyzer(index, 6);
        List<FilterRuleRecord> filterRules = securityAnalyzer.extractFilterRules();
        List<EndpointRecord> boundEndpoints = securityAnalyzer.bindRulesToEndpoints(rawEndpoints, filterRules);

        RiskScorer riskScorer = new RiskScorer();
        List<EndpointRecord> assessedEndpoints = new ArrayList<>(boundEndpoints.size());
        for (EndpointRecord ep : boundEndpoints) {
            RiskAssessment assessment = riskScorer.assess(ep);
            assessedEndpoints.add(new EndpointRecord(
                    ep.id(),
                    ep.httpMethods(),
                    ep.paths(),
                    ep.controllerClass(),
                    ep.handlerMethod(),
                    ep.methodAnnotations(),
                    ep.effectiveMethodAuth(),
                    ep.matchedFilterRules(),
                    assessment
            ));
        }

        AnalysisReport report = new AnalysisReport(
                jarPath.getFileName().toString(),
                index.getAppClassesCount(),
                index.getIndexedLibClassesCount(),
                filterRules.size(),
                filterRules,
                assessedEndpoints.size(),
                assessedEndpoints
        );

        JsonReportWriter writer = new JsonReportWriter();
        System.out.println(writer.toJson(report));

        if (args.length >= 2) {
            Path outPath = Path.of(args[1]);
            writer.writeToFile(outPath, report);
        }
    }
}