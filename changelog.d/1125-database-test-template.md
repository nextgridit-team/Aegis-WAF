---
category: Changed
title: Database tests copy one prepared template database
---
- **Database tests get their own database.** Each database test copies one prepared template database that is initialized once, so parallel tests no longer queue on the migration lock and reach the product's 15-second statement timeout under load. The product's statement timeout and migration lock are unchanged.
