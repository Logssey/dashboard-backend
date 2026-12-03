package com.logssey.secret.query;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.Comparator;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import com.logssey.secret.risk.SecretWorkPriority;

class SecretTaskGuidancePriorityTest {
  @Test void openLocationsGetTheSameLevelAsTheKeyDetailFromTheirGrade() {
    assertThat(SecretTaskGuidance.workPriority(Map.of("severity", "HIGH")))
        .containsEntry("workPriorityLevel", "PRIORITY").containsEntry("workPriorityReasonCode", "UNRESOLVED_HIGH");
    assertThat(SecretTaskGuidance.workPriority(Map.of("severity", "LOW", "effectiveSeverity", "CRITICAL")))
        .containsEntry("workPriorityLevel", "IMMEDIATE");
    assertThat(SecretTaskGuidance.workPriority(Map.of()))
        .containsEntry("workPriorityLevel", "GENERAL").containsEntry("workPriorityReasonCode", "EVIDENCE_REQUIRES_REVIEW");
  }

  @Test void moreUrgentLevelsSortFirst() {
    var levels = List.of("PLANNED", "GENERAL", "IMMEDIATE", "PRIORITY", "INVENTORY");
    assertThat(levels.stream().sorted(Comparator.comparingInt(SecretWorkPriority::rank)).toList())
        .containsExactly("IMMEDIATE", "PRIORITY", "GENERAL", "PLANNED", "INVENTORY");
  }
}
