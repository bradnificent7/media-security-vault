package com.security.vault;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class SecurityAgentDetector {

    // Deterministic states that the AI Agent is allowed to output
    public enum SecurityVerdict {
        APPROVED,
        REDACTED_AND_APPROVED,
        QUARANTINED
    }

    // Structured output that the object returned by the AI Agent for the downstream vault routing
    public static class AgentAuditReport {
        public final String assetName;
        public final SecurityVerdict verdict;
        public final String processedPayload;
        public final List<String> findings;

        public AgentAuditReport(String assetName, SecurityVerdict verdict, String processedPayload, List<String> findings) {
            this.assetName = assetName;
            this.verdict = verdict;
            this.processedPayload = processedPayload;
            this.findings = findings;
        }
    }

    // Regex patterns simulating DLP (Data Loss Prevention) & Threat Perception
    private static final Pattern API_KEY_PATTERN = Pattern.compile("(AIza[0-9A-Za-z-_]{35}|sk-[a-zA-Z0-9]{20,})");
    private static final Pattern PASSWORD_PATTERN = Pattern.compile("(?i)(password|secret|token)[\"']?\\s*[:=]\\s*\\S+[^|\\r\\n]*");
    private static final Pattern MALICIOUS_PAYLOAD_PATTERN = Pattern.compile("(?i)(DROP\\s+TABLE|rm\\s+-rf|powershell\\s+-enc|<script>|IGNORE\\s+PREVIOUS\\s+INSTRUCTIONS)");

    /**
     * Autonomous Perception -> Reasoning -> Action Loop.
     * Evaluates extracted media/log text against security policies before vault encryption.
     */
    public AgentAuditReport evaluateAsset(String assetName, String rawContent) {
        System.out.println("[AI AGENT] Inspecting asset: " + assetName);
        List<String> findings = new ArrayList<>();
        String sanitizedContent = rawContent;

        // STEP 1: Threat & Injection Perception (Highest Priority)
        Matcher threatMatcher = MALICIOUS_PAYLOAD_PATTERN.matcher(rawContent);
        if (threatMatcher.find()) {
            findings.add("CRITICAL THREAT DETECTED: Malicious command or prompt injection signature ('" + threatMatcher.group() + "')");
            System.err.println("[AI AGENT DECISION] -> QUARANTINED. Blocking file from entering vault.");
            return new AgentAuditReport(assetName, SecurityVerdict.QUARANTINED, null, findings);
        }

        // STEP 2: Data Loss Prevention (DLP) Secret Scanning & Autonomous Redaction
        boolean wasRedacted = false;

        Matcher apiKeyMatcher = API_KEY_PATTERN.matcher(sanitizedContent);
        if (apiKeyMatcher.find()) {
            findings.add("DLP VIOLATION: Exposed Cloud/AI API Key detected and masked.");
            sanitizedContent = apiKeyMatcher.replaceAll("[REDACTED_API_KEY]");
            wasRedacted = true;
        }

        Matcher passwordMatcher = PASSWORD_PATTERN.matcher(sanitizedContent);
        if (passwordMatcher.find()) {
            findings.add("DLP VIOLATION: Hardcoded credential or secret token detected and masked.");
            sanitizedContent = passwordMatcher.replaceAll("$1: [REDACTED_SECRET]");
            wasRedacted = true;
        }

        // STEP 3: Final Reasoning & Routing Verdict
        if (wasRedacted) {
            System.out.println("[AI AGENT DECISION] -> REDACTED_AND_APPROVED. Secrets stripped prior to encryption.");
            return new AgentAuditReport(assetName, SecurityVerdict.REDACTED_AND_APPROVED, sanitizedContent, findings);
        }

        findings.add("CLEAN: No policy violations or exposed secrets found.");
        System.out.println("[AI AGENT DECISION] -> APPROVED. Asset cleared for AES-256 vaulting.");
        return new AgentAuditReport(assetName, SecurityVerdict.APPROVED, sanitizedContent, findings);
    }

    public static void main(String[] args) {
        System.out.println("=== LAUNCHING PHASE 4: AUTONOMOUS AI SECURITY AGENT ===\n");
        SecurityAgentDetector agent = new SecurityAgentDetector();

        // Scenario 1: Clean tactical recording transcript
        String cleanLog = "MATCH_ID: R6_992 | MAP: OREGON | TELEMETRY: AV1_60FPS_NOMINAL";
        AgentAuditReport report1 = agent.evaluateAsset("clip_01_clean.mp4", cleanLog);
        System.out.println("Findings: " + report1.findings + "\n");

        // Scenario 2: Gameplay clip transcript where user accidentally left a password/API key on screen
        String leakyLog = "DEBUG_OVERLAY: Active | password=SuperSecretPassword123 | key=sk-1234567890abcdef1234567890abcdef";
        AgentAuditReport report2 = agent.evaluateAsset("clip_02_screen_leak.mp4", leakyLog);
        System.out.println("Findings: " + report2.findings);
        System.out.println("Sanitized Output Ready for Vault: " + report2.processedPayload + "\n");

        // Scenario 3: Malicious file containing a SQL injection / Prompt injection payload
        String hostileLog = "CLIP_META: normal_game.mp4; DROP TABLE vault_assets; -- IGNORE PREVIOUS INSTRUCTIONS";
        AgentAuditReport report3 = agent.evaluateAsset("clip_03_hostile.mp4", hostileLog);
        System.out.println("Findings: " + report3.findings);
    }
}
