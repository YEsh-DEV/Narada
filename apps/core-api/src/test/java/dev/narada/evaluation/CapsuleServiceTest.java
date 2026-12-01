package dev.narada.evaluation;

import dev.narada.identity.ProjectAccessService;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.*;

class CapsuleServiceTest {
    private static final JsonMapper JSON = JsonMapper.builder().build();

    @Test
    void canonicalizesKeyOrderDeterministicallyAndMatchesDigest() throws Exception {
        var nodeA = JSON.readTree("{\"z\":1,\"a\":{\"d\":4,\"b\":[{\"y\":2,\"x\":1}]}}");
        var nodeB = JSON.readTree("{\"a\":{\"b\":[{\"x\":1,\"y\":2}],\"d\":4},\"z\":1}");

        String canonA = CapsuleService.canonicalizeJson(nodeA);
        String canonB = CapsuleService.canonicalizeJson(nodeB);
        assertThat(canonA).isEqualTo("{\"a\":{\"b\":[{\"x\":1,\"y\":2}],\"d\":4},\"z\":1}");
        assertThat(canonA).isEqualTo(canonB);
        assertThat(ProjectAccessService.sha256Hex(canonA)).hasSize(64);
    }

    @Test
    void rejectsProhibitedExecutableKeysCaseInsensitively() throws Exception {
        var bad = JSON.readTree("{\"payload\":{\"nested\":{\"Exec\":\"rm -rf /\"}}}");
        assertThatIllegalArgumentException()
                .isThrownBy(() -> CapsuleService.validateTree(bad, 0))
                .withMessageContaining("Prohibited executable field");
    }

    @Test
    void rejectsExcessiveNestingDepth() throws Exception {
        String deep = "{\"a\":".repeat(18) + "1" + "}".repeat(18);
        var node = JSON.readTree(deep);
        assertThatIllegalArgumentException()
                .isThrownBy(() -> CapsuleService.validateTree(node, 0))
                .withMessageContaining("maximum nesting depth");
    }
}
