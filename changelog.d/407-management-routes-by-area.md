---
category: Changed
title: Each management-API area registers its own routes
---
- **Routes live with their area.** Every management-API area now registers its routes from its own file, and the shared handler builder only runs the registered areas and wraps the mux with the security headers. A feature that adds a route edits only its area's file, so two features in different areas no longer collide on one shared registration list. The registered route set and every handler are unchanged.
