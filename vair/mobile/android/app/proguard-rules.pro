# The engines call the app and its library by name (gomobile).
-keep class go.** { *; }
-keep class io.github.lm705.vair.libvair.** { *; }

# The report of a crash is to be read as it is: the source is open, there is nothing to hide in the names.
-dontobfuscate
-keepattributes SourceFile,LineNumberTable
