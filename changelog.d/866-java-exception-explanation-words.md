---
category: Security
title: Java cast explanations refuse listed entries without a package part inside longer identifiers
---
- **Cast explanations hold every listed entry to the list.** The JVM's `ClassCastException` module and loader explanation now refuses a listed name in the module name, module version or loader class name in any spelling the rule's own matcher can find, including entries without a package part and camel-case words inside a longer identifier, as it already did for exact spellings and names that contain a dot. Real JVM spellings keep passing: numeric and pre-release module versions, the JDK's own class loaders such as `java.net.URLClassLoader` and the `ClassLoaders` types, plain or as an array-type descriptor.
- **Evidence.** The hit stays in the rule IDs and is not listed in `prose_waived_rule_ids`; engine tests cover each shape with prose confirmation on and off, and the held-out Java exception set carries the new cases.
