/**
 * Every code point `escapeForTerminal` writes as an escape, by class, read from the running
 * runtime's Unicode tables: the controls (LF among them, which it keeps unless asked), the format
 * characters, the line and paragraph separators, every space separator but the space, private-use,
 * unassigned and default-ignorable code points, U+2800 and an unpaired surrogate.
 */
export const ESCAPED_CLASS =
  /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Co}\p{Cn}\p{Cs}\p{Default_Ignorable_Code_Point}\u2800]|(?! )\p{Zs}/u;
