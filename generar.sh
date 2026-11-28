#!/bin/bash
# Regenerates lexers, parsers and symbol classes in src/main/java from spec/*.flex and spec/*.cup.
# Needs the `jflex` and `cup` commands (Fedora: sudo dnf install jflex java_cup). CUP aborts on any conflict (-expect 0).
cd "$(dirname "$0")" || exit 1
J=src/main/java/waflite
set -e
cup -expect 0 -package waflite.parser -destdir $J/parser -parser RulesParser -symbols RulesSym spec/rules.cup
cup -expect 0 -package waflite.sql    -destdir $J/sql    -parser SqlParser   -symbols SqlSym   spec/sql.cup
for f in rules httplog rawhttp; do jflex --nobak -d $J/lexer spec/$f.flex; done
jflex --nobak -d $J/sql spec/sql.flex
