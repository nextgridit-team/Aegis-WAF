#!/usr/bin/env python3
"""Rename the #305 placeholder_* family to template_* (PR #317's approved
vocabulary) in the branch-owned files, so it stops colliding with main's
merged #308 placeholder_confirmation namespace."""
import re
import sys

IDENT = [
    ("PlaceholderConfirmation", "TemplateConfirmation"),
    ("normalizePlaceholderConfirmation", "normalizeTemplateConfirmation"),
    ("PlaceholderWaived", "TemplateWaived"),
    ("placeholderWaived", "templateWaived"),
    ("placeholderArguments", "templateArguments"),
    ("placeholderRules", "templateRules"),
    ("placeholderMaxName", "templateMaxName"),
    ("placeholderMaxCount", "templateMaxCount"),
    ("placeholderMaxValue", "templateMaxValue"),
    ("placeholderName", "templateName"),
    ("placeholderReserved", "templateReserved"),
    ("placeholderValue", "templateValue"),
    ("placeholderEnd", "templateEnd"),
    ("waivePlaceholder", "waiveTemplate"),
    ("placeholderForm", "templateForm"),
    ("PlaceholderHeaderAndPath", "TemplateHeaderAndPath"),
    ("PlaceholderLookAlikesStayBlocked", "TemplateLookAlikesStayBlocked"),
    ("PlaceholdersPassWithEvidence", "TemplatesPassWithEvidence"),
    ("PlaceholderSetting", "TemplateSetting"),
    ("PlaceholderValue", "TemplateValue"),
]
FIELD = [
    ("modes.placeholders", "modes.templates"),
    ("w.placeholders", "w.templates"),
    ("w.placeholder.", "w.template."),
]
STRINGS = [
    ("placeholder_confirmation", "template_confirmation"),
    ("placeholder_waived_rule_ids", "template_waived_rule_ids"),
    ("placeholder_confirmed", "template_confirmed"),
    ("placeholder confirmation must be on or off", "template confirmation must be on or off"),
    ("Placeholder confirmation (issue #305)", "Template confirmation (issue #305)"),
    ("placeholder confirmation claims it", "template confirmation claims it"),
    ("placeholder confirmation", "template confirmation"),
]


def apply(path, ident=True, field=True, strings=True):
    with open(path) as f:
        text = f.read()
    orig = text
    if ident:
        for old, new in IDENT:
            text = re.sub(r"\b%s\b" % re.escape(old), new, text)
    if field:
        for old, new in FIELD:
            text = text.replace(old, new)
    if strings:
        for old, new in STRINGS:
            text = text.replace(old, new)
    if text != orig:
        with open(path, "w") as f:
            f.write(text)
        print("rewrote", path)
    else:
        print("unchanged", path)


apply("internal/app/template_placeholders.go")
apply("internal/app/template_placeholders_test.go")
