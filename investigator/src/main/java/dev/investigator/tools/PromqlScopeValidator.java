package dev.investigator.tools;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Validates that a PromQL expression passed to {@code getMetric} stays within the requested
 * service and investigation window:
 *
 * <ul>
 *   <li>Every vector selector uses braces and includes an exact {@code service="<service>"} matcher
 *       (no bare metric names, no cross-service or regex {@code service} matchers).
 *   <li>No {@code offset} or {@code @} time-shifting modifiers are present outside string literals.
 *   <li>Every range or subquery bracket {@code [...]} uses positive durations at most {@code maxRange}.
 * </ul>
 */
final class PromqlScopeValidator {

    static final String UNSCOPED_ERROR = "PromQL must scope every selector to the requested service";
    static final String TIME_MODIFIER_ERROR = "PromQL time-shifting modifiers (offset, @) are not allowed";
    static final String RANGE_TOO_LONG_ERROR = "PromQL range duration exceeds the maximum allowed span";
    static final String INVALID_SYNTAX_ERROR = "PromQL syntax could not be validated";

    private static final Set<String> MODIFIERS_WITH_LABEL_LIST = Set.of(
            "by", "without", "on", "ignoring", "group_left", "group_right");

    private static final Set<String> KEYWORDS = Set.of(
            "and", "or", "unless", "by", "without", "on", "ignoring",
            "group_left", "group_right", "bool", "inf", "nan",
            "sum", "min", "max", "avg", "group", "stddev", "stdvar",
            "count", "count_values", "bottomk", "topk", "quantile",
            "limitk", "limit_ratio");

    private PromqlScopeValidator() {
    }

    static void validate(String expectedService, String promql, Duration maxRange) {
        List<Token> tokens = tokenize(promql, expectedService);
        String scopeHint = "include service=\"" + expectedService
                + "\" on every metric selector, e.g. metric{service=\"" + expectedService + "\"}";
        String rangeHint = "use a range of at most " + formatDuration(maxRange) + ", such as [5m]";

        int selectorCount = 0;
        int i = 0;
        // Track whether the current '(' opened a label list (e.g. by (...)) vs a function/grouping expr.
        List<Boolean> parenIsLabelList = new ArrayList<>();

        while (i < tokens.size()) {
            Token tok = tokens.get(i);
            switch (tok.kind) {
                case AT -> throw new ToolRejectedException(TIME_MODIFIER_ERROR,
                        "remove @; time bounds are set by start and end");
                case LBRACE -> {
                    int close = findMatching(tokens, i, Kind.LBRACE, Kind.RBRACE, scopeHint);
                    validateSelectorMatchers(tokens.subList(i + 1, close), expectedService, scopeHint);
                    selectorCount++;
                    i = close + 1;
                }
                case LBRACKET -> {
                    int close = findMatching(tokens, i, Kind.LBRACKET, Kind.RBRACKET, rangeHint);
                    validateBracket(tokens.subList(i + 1, close), maxRange, rangeHint);
                    i = close + 1;
                }
                case LPAREN -> {
                    boolean isLabelList = i > 0 && tokens.get(i - 1).kind == Kind.IDENT
                            && MODIFIERS_WITH_LABEL_LIST.contains(tokens.get(i - 1).text.toLowerCase(Locale.ROOT));
                    parenIsLabelList.add(isLabelList);
                    i++;
                }
                case RPAREN -> {
                    if (parenIsLabelList.isEmpty()) {
                        throw new ToolRejectedException(INVALID_SYNTAX_ERROR, scopeHint);
                    }
                    parenIsLabelList.removeLast();
                    i++;
                }
                case IDENT -> {
                    String lower = tok.text.toLowerCase(Locale.ROOT);
                    if ("offset".equals(lower)) {
                        throw new ToolRejectedException(TIME_MODIFIER_ERROR,
                                "remove offset; time bounds are set by start and end");
                    }
                    boolean insideLabelList = !parenIsLabelList.isEmpty() && parenIsLabelList.getLast();
                    Kind nextKind = i + 1 < tokens.size() ? tokens.get(i + 1).kind : null;
                    if (!insideLabelList
                            && nextKind != Kind.LBRACE
                            && nextKind != Kind.LPAREN
                            && !KEYWORDS.contains(lower)) {
                        throw new ToolRejectedException(UNSCOPED_ERROR, scopeHint);
                    }
                    i++;
                }
                case RBRACE, RBRACKET -> throw new ToolRejectedException(INVALID_SYNTAX_ERROR, scopeHint);
                default -> i++;
            }
        }
        if (!parenIsLabelList.isEmpty() || selectorCount == 0) {
            throw new ToolRejectedException(selectorCount == 0 ? UNSCOPED_ERROR : INVALID_SYNTAX_ERROR, scopeHint);
        }
    }

    private static int findMatching(List<Token> tokens, int openIndex, Kind openKind, Kind closeKind, String hint) {
        int depth = 0;
        for (int i = openIndex; i < tokens.size(); i++) {
            Kind k = tokens.get(i).kind;
            if (k == openKind) {
                depth++;
            } else if (k == closeKind) {
                depth--;
                if (depth == 0) {
                    return i;
                }
            } else if (openKind == Kind.LBRACE && k == Kind.LBRACE && i != openIndex) {
                throw new ToolRejectedException(INVALID_SYNTAX_ERROR, hint);
            }
        }
        throw new ToolRejectedException(INVALID_SYNTAX_ERROR, hint);
    }

    private static void validateSelectorMatchers(List<Token> inner, String expectedService, String hint) {
        int serviceMatches = 0;
        int i = 0;
        while (i < inner.size()) {
            if (inner.get(i).kind == Kind.COMMA) {
                i++;
                continue;
            }
            if (i + 2 >= inner.size()
                    || inner.get(i).kind != Kind.IDENT
                    || !isMatcherOp(inner.get(i + 1).kind)
                    || inner.get(i + 2).kind != Kind.STRING) {
                throw new ToolRejectedException(INVALID_SYNTAX_ERROR, hint);
            }
            String label = inner.get(i).text;
            Kind op = inner.get(i + 1).kind;
            String value = inner.get(i + 2).text;
            if ("service".equals(label)) {
                if (op != Kind.EQ || !expectedService.equals(value)) {
                    throw new ToolRejectedException(UNSCOPED_ERROR, hint);
                }
                serviceMatches++;
            }
            i += 3;
            if (i < inner.size()) {
                if (inner.get(i).kind != Kind.COMMA) {
                    throw new ToolRejectedException(INVALID_SYNTAX_ERROR, hint);
                }
                i++;
            }
        }
        if (serviceMatches != 1) {
            throw new ToolRejectedException(UNSCOPED_ERROR, hint);
        }
    }

    private static void validateBracket(List<Token> inner, Duration maxRange, String hint) {
        if (inner.isEmpty()) {
            throw new ToolRejectedException(INVALID_SYNTAX_ERROR, hint);
        }
        StringBuilder current = new StringBuilder();
        List<String> parts = new ArrayList<>(2);
        for (Token tok : inner) {
            if (tok.kind == Kind.AT) {
                throw new ToolRejectedException(TIME_MODIFIER_ERROR,
                        "remove @; time bounds are set by start and end");
            }
            if (tok.kind == Kind.IDENT && "offset".equalsIgnoreCase(tok.text)) {
                throw new ToolRejectedException(TIME_MODIFIER_ERROR,
                        "remove offset; time bounds are set by start and end");
            }
            if (tok.kind == Kind.COLON) {
                parts.add(current.toString());
                current.setLength(0);
            } else if (tok.kind == Kind.IDENT || tok.kind == Kind.NUMBER || tok.kind == Kind.OTHER) {
                current.append(tok.text);
            } else {
                throw new ToolRejectedException(INVALID_SYNTAX_ERROR, hint);
            }
        }
        parts.add(current.toString());
        if (parts.size() > 2 || parts.getFirst().isEmpty()) {
            throw new ToolRejectedException(INVALID_SYNTAX_ERROR, hint);
        }
        Duration range = parsePromqlDuration(parts.getFirst(), hint);
        if (range.isZero() || range.isNegative() || range.compareTo(maxRange) > 0) {
            throw new ToolRejectedException(RANGE_TOO_LONG_ERROR, hint);
        }
        if (parts.size() == 2 && !parts.get(1).isEmpty()) {
            Duration step = parsePromqlDuration(parts.get(1), hint);
            if (step.isZero() || step.isNegative() || step.compareTo(maxRange) > 0) {
                throw new ToolRejectedException(RANGE_TOO_LONG_ERROR, hint);
            }
        }
    }

    static Duration parsePromqlDuration(String raw, String hint) {
        int i = 0;
        Duration total = Duration.ZERO;
        while (i < raw.length()) {
            int numStart = i;
            while (i < raw.length() && Character.isDigit(raw.charAt(i))) {
                i++;
            }
            if (i == numStart || i >= raw.length()) {
                throw new ToolRejectedException(INVALID_SYNTAX_ERROR, hint);
            }
            long amount;
            try {
                amount = Long.parseLong(raw.substring(numStart, i));
            } catch (NumberFormatException e) {
                throw new ToolRejectedException(RANGE_TOO_LONG_ERROR, hint);
            }
            int unitStart = i;
            while (i < raw.length() && Character.isLetter(raw.charAt(i))) {
                i++;
            }
            String unit = raw.substring(unitStart, i);
            Duration segment = switch (unit) {
                case "ms" -> Duration.ofMillis(amount);
                case "s" -> Duration.ofSeconds(amount);
                case "m" -> Duration.ofMinutes(amount);
                case "h" -> Duration.ofHours(amount);
                case "d" -> Duration.ofDays(amount);
                case "w" -> Duration.ofDays(Math.multiplyExact(amount, 7));
                case "y" -> Duration.ofDays(Math.multiplyExact(amount, 365));
                default -> throw new ToolRejectedException(INVALID_SYNTAX_ERROR, hint);
            };
            total = total.plus(segment);
        }
        return total;
    }

    private static boolean isMatcherOp(Kind kind) {
        return kind == Kind.EQ || kind == Kind.NEQ || kind == Kind.RE || kind == Kind.NRE;
    }

    private static String formatDuration(Duration d) {
        long hours = d.toHours();
        if (hours > 0 && d.toMinutes() % 60 == 0) {
            return hours + "h";
        }
        long minutes = d.toMinutes();
        if (minutes > 0 && d.toSeconds() % 60 == 0) {
            return minutes + "m";
        }
        return d.toSeconds() + "s";
    }

    private static List<Token> tokenize(String s, String expectedService) {
        String hint = "include service=\"" + expectedService + "\" on every metric selector";
        List<Token> tokens = new ArrayList<>();
        int n = s.length();
        int i = 0;
        while (i < n) {
            char c = s.charAt(i);
            if (Character.isWhitespace(c)) {
                i++;
                continue;
            }
            if (c == '#') {
                while (i < n && s.charAt(i) != '\n') {
                    i++;
                }
                continue;
            }
            if (c == '"' || c == '\'' || c == '`') {
                char quote = c;
                StringBuilder lit = new StringBuilder();
                i++;
                boolean closed = false;
                while (i < n) {
                    char ch = s.charAt(i++);
                    if (quote != '`' && ch == '\\') {
                        if (i >= n) {
                            throw new ToolRejectedException(INVALID_SYNTAX_ERROR, hint);
                        }
                        char esc = s.charAt(i++);
                        lit.append(switch (esc) {
                            case 'n' -> '\n';
                            case 't' -> '\t';
                            case 'r' -> '\r';
                            default -> esc;
                        });
                    } else if (ch == quote) {
                        closed = true;
                        break;
                    } else {
                        lit.append(ch);
                    }
                }
                if (!closed) {
                    throw new ToolRejectedException(INVALID_SYNTAX_ERROR, hint);
                }
                tokens.add(new Token(Kind.STRING, lit.toString()));
                continue;
            }
            switch (c) {
                case '{' -> { tokens.add(new Token(Kind.LBRACE, "{")); i++; }
                case '}' -> { tokens.add(new Token(Kind.RBRACE, "}")); i++; }
                case '(' -> { tokens.add(new Token(Kind.LPAREN, "(")); i++; }
                case ')' -> { tokens.add(new Token(Kind.RPAREN, ")")); i++; }
                case '[' -> { tokens.add(new Token(Kind.LBRACKET, "[")); i++; }
                case ']' -> { tokens.add(new Token(Kind.RBRACKET, "]")); i++; }
                case ',' -> { tokens.add(new Token(Kind.COMMA, ",")); i++; }
                case ':' -> { tokens.add(new Token(Kind.COLON, ":")); i++; }
                case '@' -> { tokens.add(new Token(Kind.AT, "@")); i++; }
                case '=' -> {
                    if (i + 1 < n && s.charAt(i + 1) == '~') {
                        tokens.add(new Token(Kind.RE, "=~"));
                        i += 2;
                    } else if (i + 1 < n && s.charAt(i + 1) == '=') {
                        tokens.add(new Token(Kind.OTHER, "=="));
                        i += 2;
                    } else {
                        tokens.add(new Token(Kind.EQ, "="));
                        i++;
                    }
                }
                case '!' -> {
                    if (i + 1 < n && s.charAt(i + 1) == '~') {
                        tokens.add(new Token(Kind.NRE, "!~"));
                        i += 2;
                    } else if (i + 1 < n && s.charAt(i + 1) == '=') {
                        tokens.add(new Token(Kind.NEQ, "!="));
                        i += 2;
                    } else {
                        tokens.add(new Token(Kind.OTHER, "!"));
                        i++;
                    }
                }
                default -> {
                    if (Character.isDigit(c) || (c == '.' && i + 1 < n && Character.isDigit(s.charAt(i + 1)))) {
                        int start = i;
                        while (i < n && (Character.isLetterOrDigit(s.charAt(i)) || s.charAt(i) == '.')) {
                            if ((s.charAt(i) == 'e' || s.charAt(i) == 'E') && i + 1 < n
                                    && (s.charAt(i + 1) == '+' || s.charAt(i + 1) == '-')) {
                                i += 2;
                            } else {
                                i++;
                            }
                        }
                        tokens.add(new Token(Kind.NUMBER, s.substring(start, i)));
                    } else if (isIdentStart(c)) {
                        int start = i;
                        while (i < n && isIdentPart(s.charAt(i))) {
                            i++;
                        }
                        tokens.add(new Token(Kind.IDENT, s.substring(start, i)));
                    } else {
                        tokens.add(new Token(Kind.OTHER, String.valueOf(c)));
                        i++;
                    }
                }
            }
        }
        return tokens;
    }

    private static boolean isIdentStart(char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == ':';
    }

    private static boolean isIdentPart(char c) {
        return isIdentStart(c) || (c >= '0' && c <= '9');
    }

    private enum Kind {
        IDENT, NUMBER, STRING,
        LBRACE, RBRACE, LPAREN, RPAREN, LBRACKET, RBRACKET,
        COMMA, COLON, AT,
        EQ, NEQ, RE, NRE,
        OTHER
    }

    private record Token(Kind kind, String text) {
    }
}
