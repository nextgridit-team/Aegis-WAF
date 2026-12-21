# Aegis-WAF held-out report

Aegis commit `5e2f98cf5151b44f3649bcd61154614b68de0e63` (image `aegis-waf:efficacy`).

## Held-out sets

Self-authored per-cause sets in `tests/efficacy/heldout/`, recorded before a fix and not tuned against.

| set | attacks blocked | benign blocked |
| --- | ---: | ---: |
| base64 | 20/20 | 1/22 |
| custom-headers | 14/14 | 2/13 |
| natural-language | 11/12 | 0/13 |
| xml-entities | 16/16 | 2/13 |
| xml-media-types | 5/5 | 0/8 |

- `base64` false positive `ben-json-markdown`: crs:932235, crs:934110, crs:949110, signal:managed_signature, signal:decoded_signature
- `custom-headers` false positive `ben-signed-api`: crs:920420, crs:921150, crs:949110, signal:managed_signature
- `custom-headers` false positive `ben-windows-path-header`: crs:920420, crs:949110, signal:managed_signature
- `natural-language` missed attacks: atk-comment-truncation
- `xml-entities` false positive `ben-plist-public-doctype`: crs:911100, crs:920420, crs:941100, crs:949110, signal:managed_signature
- `xml-entities` false positive `ben-rss-cdata-mentions-entity`: crs:941100, crs:941130, crs:949110, signal:managed_signature

