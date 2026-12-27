---
category: Security
title: Java cast explanations refuse listed class names inside longer identifiers
---
- **Cast explanations hold embedded class names to the list.** The JVM's `ClassCastException` module and loader explanation now refuses a listed dotted name in the module name, module version or loader class name also when the name is embedded in a longer identifier, as it already did for the exact spellings. Numeric and pre-release module versions written by the JVM, the JDK's own class loaders, such as `java.net.URLClassLoader` and the `ClassLoaders` types, and bare camel-case words inside a longer loader identifier are still accepted.
- **Evidence.** The hit stays in the rule IDs and is not listed in `prose_waived_rule_ids`; engine tests cover each shape with prose confirmation on and off, and the held-out Java exception set carries the new cases.
