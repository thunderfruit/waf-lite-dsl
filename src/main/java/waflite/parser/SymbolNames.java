package waflite.parser;

import java.lang.reflect.Field;
import java.lang.reflect.Modifier;

/** Maps CUP terminal ids back to their names for error messages. */
public final class SymbolNames {
    private SymbolNames() {
    }

    public static String name(int id) {
        for (Field f : RulesSym.class.getFields()) {
            try {
                if (Modifier.isStatic(f.getModifiers()) && f.getType() == int.class && f.getInt(null) == id) {
                    return f.getName();
                }
            } catch (IllegalAccessException e) {
                throw new IllegalStateException(e);
            }
        }
        return "#" + id;
    }
}
