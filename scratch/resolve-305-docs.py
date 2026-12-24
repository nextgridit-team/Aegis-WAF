#!/usr/bin/env python3
"""Resolve the docs/management-api/03-address-objects-geo-agents.md conflict:
take main's evolved paragraph, insert the branch's own #305 sentence (strings
renamed to the template_* family) after the image_confirmation sentence."""
path = "docs/management-api/03-address-objects-geo-agents.md"
with open(path) as f:
    lines = f.read().split("\n")
assert lines[21].startswith("<<<<<<< HEAD"), lines[21][:40]
assert lines[23] == "=======", lines[23][:40]
head_para, main_para = lines[22], lines[24]
assert lines[25].startswith(">>>>>>> origin/main")

# The branch's #305 sentence, from the HEAD side, renamed to template_*.
start = head_para.find("`placeholder_confirmation`")
end = head_para.find("(#305).", start)
assert start >= 0 and end >= 0
sentence = head_para[start:end + len("(#305).")]
for old, new in [
    ("`placeholder_confirmation`", "`template_confirmation`"),
    ("`placeholder_waived_rule_ids`", "`template_waived_rule_ids`"),
    ("`placeholder_confirmed`", "`template_confirmed`"),
]:
    sentence = sentence.replace(old, new)
assert "placeholder_" not in sentence

anchor = "(#296). "
j = main_para.find(anchor)
assert j >= 0 and "image_confirmation" in main_para[:j]
assert "template_confirmation" not in main_para
resolved = main_para[:j + len(anchor)] + sentence + " " + main_para[j + len(anchor):]
lines[21:26] = [resolved]
with open(path, "w") as f:
    f.write("\n".join(lines))
print("resolved", path)
