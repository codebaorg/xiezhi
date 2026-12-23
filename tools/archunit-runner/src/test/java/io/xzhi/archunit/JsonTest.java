package io.xzhi.archunit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class JsonTest {
    @Test
    void parsesStringsObjectsAndArrays() throws Exception {
        Object parsed = Json.parse("{\"a\":[true,false,null,\"x\"],\"b\":12}");
        assertTrue(parsed instanceof Map<?, ?>);
        Map<?, ?> map = (Map<?, ?>) parsed;
        assertTrue(map.get("a") instanceof List<?>);
        List<?> list = (List<?>) map.get("a");
        assertEquals(Boolean.TRUE, list.get(0));
        assertEquals(Boolean.FALSE, list.get(1));
        assertEquals(null, list.get(2));
        assertEquals("x", list.get(3));
        assertEquals("12", ((Json.Number) map.get("b")).raw);
    }

    @Test
    void acceptsValidSurrogatePairEscapes() throws Exception {
        Object parsed = Json.parse("\"\\uD83D\\uDE00\"");
        assertEquals("\uD83D\uDE00", parsed);
    }

    @Test
    void rejectsLoneHighSurrogate() {
        Json.JsonException ex = assertThrows(Json.JsonException.class, () -> Json.parse("\"\\uD800\""));
        assertEquals("lone_surrogate", ex.getMessage());
    }

    @Test
    void rejectsLoneLowSurrogate() {
        Json.JsonException ex = assertThrows(Json.JsonException.class, () -> Json.parse("\"\\uDC00\""));
        assertEquals("lone_surrogate", ex.getMessage());
    }

    @Test
    void rejectsHighSurrogateFollowedByNonLowEscape() {
        assertThrows(Json.JsonException.class, () -> Json.parse("\"\\uD800\\u0041\""));
        assertThrows(Json.JsonException.class, () -> Json.parse("\"\\uD800x\""));
        assertThrows(Json.JsonException.class, () -> Json.parse("\"\\uD800\\uD800\""));
    }

    @Test
    void rejectsDuplicateKeysAndTrailingContent() {
        assertEquals("duplicate_key",
                assertThrows(Json.JsonException.class, () -> Json.parse("{\"a\":1,\"a\":2}")).getMessage());
        assertEquals("trailing_content",
                assertThrows(Json.JsonException.class, () -> Json.parse("{} trailing")).getMessage());
        assertThrows(Json.JsonException.class, () -> Json.parse("\"unterminated"));
    }
}
