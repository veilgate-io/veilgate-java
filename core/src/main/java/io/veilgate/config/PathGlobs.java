package io.veilgate.config;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/**
 * Path patterns for servers that do not bring their own matcher. {@code /auth/**} is the path
 * {@code /auth} and everything below it; a single {@code *} is exactly one path segment.
 */
public final class PathGlobs {
    private final List<Pattern> patterns = new ArrayList<>();

    public PathGlobs(List<String> globs) {
        for (String g : globs) patterns.add(compile(g.trim()));
    }

    public boolean matches(String path) {
        for (Pattern p : patterns) if (p.matcher(path).matches()) return true;
        return false;
    }

    static Pattern compile(String glob) {
        String tail = "";
        if (glob.endsWith("/**")) { glob = glob.substring(0, glob.length() - 3); tail = "(?:/.*)?"; }
        StringBuilder re = new StringBuilder();
        String[] deep = glob.split("\\*\\*", -1);
        for (int i = 0; i < deep.length; i++) {
            if (i > 0) re.append(".*");
            String[] one = deep[i].split("\\*", -1);
            for (int j = 0; j < one.length; j++) {
                if (j > 0) re.append("[^/]*");
                if (!one[j].isEmpty()) re.append(Pattern.quote(one[j]));
            }
        }
        return Pattern.compile(re + tail);
    }
}
