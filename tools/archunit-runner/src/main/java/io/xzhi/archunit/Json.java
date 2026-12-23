package io.xzhi.archunit;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Minimal strict JSON parser used for the archunit-runner config file. */
final class Json {
    private static final int MAX_DEPTH = 32;

    static final class JsonException extends Exception {
        private static final long serialVersionUID = 1L;

        JsonException(String message) {
            super(message);
        }
    }

    /** Marker wrapper for JSON numbers (the config schema does not use numbers except schema_version). */
    static final class Number {
        final String raw;

        Number(String raw) {
            this.raw = raw;
        }
    }

    private final String text;
    private int pos;
    private int depth;

    private Json(String text) {
        this.text = text;
    }

    static Object parse(String text) throws JsonException {
        Json parser = new Json(text);
        parser.skipWhitespace();
        Object value = parser.parseValue();
        parser.skipWhitespace();
        if (parser.pos != text.length()) {
            throw new JsonException("trailing_content");
        }
        return value;
    }

    private Object parseValue() throws JsonException {
        if (pos >= text.length()) {
            throw new JsonException("unexpected_end");
        }
        char c = text.charAt(pos);
        return switch (c) {
            case '{' -> parseObject();
            case '[' -> parseArray();
            case '"' -> parseString();
            case 't' -> parseLiteral("true", Boolean.TRUE);
            case 'f' -> parseLiteral("false", Boolean.FALSE);
            case 'n' -> parseLiteral("null", null);
            default -> {
                if (c == '-' || (c >= '0' && c <= '9')) {
                    yield parseNumber();
                }
                throw new JsonException("invalid_token");
            }
        };
    }

    private Map<String, Object> parseObject() throws JsonException {
        enter();
        pos++; // {
        Map<String, Object> map = new LinkedHashMap<>();
        skipWhitespace();
        if (peek('}')) {
            pos++;
            leave();
            return map;
        }
        while (true) {
            skipWhitespace();
            if (!peek('"')) {
                throw new JsonException("expected_object_key");
            }
            String key = parseString();
            skipWhitespace();
            if (!peek(':')) {
                throw new JsonException("expected_colon");
            }
            pos++;
            skipWhitespace();
            Object value = parseValue();
            if (map.containsKey(key)) {
                throw new JsonException("duplicate_key");
            }
            map.put(key, value);
            skipWhitespace();
            if (peek(',')) {
                pos++;
                continue;
            }
            if (peek('}')) {
                pos++;
                leave();
                return map;
            }
            throw new JsonException("expected_object_end");
        }
    }

    private List<Object> parseArray() throws JsonException {
        enter();
        pos++; // [
        List<Object> list = new ArrayList<>();
        skipWhitespace();
        if (peek(']')) {
            pos++;
            leave();
            return list;
        }
        while (true) {
            skipWhitespace();
            list.add(parseValue());
            skipWhitespace();
            if (peek(',')) {
                pos++;
                continue;
            }
            if (peek(']')) {
                pos++;
                leave();
                return list;
            }
            throw new JsonException("expected_array_end");
        }
    }

    private String parseString() throws JsonException {
        pos++; // opening quote
        StringBuilder sb = new StringBuilder();
        while (pos < text.length()) {
            char c = text.charAt(pos++);
            if (c == '"') {
                return sb.toString();
            }
            if (c < 0x20) {
                throw new JsonException("control_char_in_string");
            }
            if (c != '\\') {
                sb.append(c);
                continue;
            }
            if (pos >= text.length()) {
                throw new JsonException("unterminated_escape");
            }
            char esc = text.charAt(pos++);
            switch (esc) {
                case '"' -> sb.append('"');
                case '\\' -> sb.append('\\');
                case '/' -> sb.append('/');
                case 'b' -> sb.append('\b');
                case 'f' -> sb.append('\f');
                case 'n' -> sb.append('\n');
                case 'r' -> sb.append('\r');
                case 't' -> sb.append('\t');
                case 'u' -> {
                    int code = readHex4();
                    char unit = (char) code;
                    if (Character.isHighSurrogate(unit)) {
                        if (pos + 6 > text.length() || text.charAt(pos) != '\\' || text.charAt(pos + 1) != 'u') {
                            throw new JsonException("lone_surrogate");
                        }
                        pos += 2;
                        int low = readHex4();
                        if (!Character.isLowSurrogate((char) low)) {
                            throw new JsonException("lone_surrogate");
                        }
                        sb.append(unit).append((char) low);
                    } else if (Character.isLowSurrogate(unit)) {
                        throw new JsonException("lone_surrogate");
                    } else {
                        sb.append(unit);
                    }
                }
                default -> throw new JsonException("invalid_escape");
            }
        }
        throw new JsonException("unterminated_string");
    }

    private int readHex4() throws JsonException {
        if (pos + 4 > text.length()) {
            throw new JsonException("invalid_unicode_escape");
        }
        int code = 0;
        for (int i = 0; i < 4; i++) {
            int digit = Character.digit(text.charAt(pos + i), 16);
            if (digit < 0) {
                throw new JsonException("invalid_unicode_escape");
            }
            code = (code << 4) | digit;
        }
        pos += 4;
        return code;
    }

    private Number parseNumber() throws JsonException {
        int start = pos;
        if (peek('-')) {
            pos++;
        }
        if (pos >= text.length()) {
            throw new JsonException("invalid_number");
        }
        char first = text.charAt(pos);
        if (first == '0') {
            pos++;
        } else if (first >= '1' && first <= '9') {
            while (pos < text.length() && isDigit(text.charAt(pos))) {
                pos++;
            }
        } else {
            throw new JsonException("invalid_number");
        }
        if (peek('.')) {
            pos++;
            int digits = 0;
            while (pos < text.length() && isDigit(text.charAt(pos))) {
                pos++;
                digits++;
            }
            if (digits == 0) {
                throw new JsonException("invalid_number");
            }
        }
        if (pos < text.length() && (text.charAt(pos) == 'e' || text.charAt(pos) == 'E')) {
            pos++;
            if (pos < text.length() && (text.charAt(pos) == '+' || text.charAt(pos) == '-')) {
                pos++;
            }
            int digits = 0;
            while (pos < text.length() && isDigit(text.charAt(pos))) {
                pos++;
                digits++;
            }
            if (digits == 0) {
                throw new JsonException("invalid_number");
            }
        }
        return new Number(text.substring(start, pos));
    }

    private Object parseLiteral(String literal, Object value) throws JsonException {
        if (!text.startsWith(literal, pos)) {
            throw new JsonException("invalid_token");
        }
        pos += literal.length();
        return value;
    }

    private boolean peek(char c) {
        return pos < text.length() && text.charAt(pos) == c;
    }

    private static boolean isDigit(char c) {
        return c >= '0' && c <= '9';
    }

    private void skipWhitespace() {
        while (pos < text.length()) {
            char c = text.charAt(pos);
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
                pos++;
            } else {
                break;
            }
        }
    }

    private void enter() throws JsonException {
        if (++depth > MAX_DEPTH) {
            throw new JsonException("nesting_too_deep");
        }
    }

    private void leave() {
        depth--;
    }
}
