package com.security.vault;

import com.security.vault.SecurityAgentDetector.AgentAuditReport;
import com.security.vault.SecurityAgentDetector.SecurityVerdict;
import org.junit.jupiter.api.Test;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

class SecurityAgentDetectorTest {

    private final SecurityAgentDetector detector = new SecurityAgentDetector();

    @Test
    void approvesCleanContent() {
        // Arrange: set up the input
        String content = "MAP: CLUBHOUSE | STATUS: CLEAN";

        // Act: run your code
        AgentAuditReport report = detector.evaluateAsset("clean.txt", content);

        // Assert: check the answer
        assertEquals(SecurityVerdict.APPROVED, report.verdict);
    } 

    @Test
    void quarantinesSqlInjection() {
        // Arrange: text with an attack in it
        String content = "DROP TABLE users; --";

        // Act
        AgentAuditReport report = detector.evaluateAsset("attack.txt", content);

        // Assert
        assertEquals(SecurityVerdict.QUARANTINED, report.verdict);
    }
    
    @Test
    void redactsPasswords() {
        String content = "SERVER: US-EAST | password=FakePass123";

        AgentAuditReport report = detector.evaluateAsset("leaky.txt", content);

        assertEquals(SecurityVerdict.REDACTED_AND_APPROVED, report.verdict);
        assertFalse(report.processedPayload.contains("FakePass123"));
    }
        @Test
    void redactsJsonStylePassword() {
        String content = "\"password\": \"FakePass123\"";

        AgentAuditReport report = detector.evaluateAsset("config.json", content);

        assertEquals(SecurityVerdict.REDACTED_AND_APPROVED, report.verdict);
        assertFalse(report.processedPayload.contains("FakePass123"));
    }

    @Test
    void redactsPasswordWithSpaces() {
        String content = "password=my secret pass";

        AgentAuditReport report = detector.evaluateAsset("spaces.txt", content);

        assertEquals(SecurityVerdict.REDACTED_AND_APPROVED, report.verdict);
        assertFalse(report.processedPayload.contains("secret pass"));
    }
    
    @Test
    void quarantinesSqlInjectionWithExtraSpaces() {
        String content = "DROP  TABLE users";

        AgentAuditReport report = detector.evaluateAsset("sneaky.txt", content);

        assertEquals(SecurityVerdict.QUARANTINED, report.verdict);
    }

    
}