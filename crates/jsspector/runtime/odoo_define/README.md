# Generated Odoo spreadsheet bundle runtime

Odoo ships the spreadsheet library as an `odoo.define` JavaScript bundle, with no npm project in its repository root. The bundle imports OWL while XLSX `load(files)` needs a real `DOMParser`. This tool-owned lockfile pins `@odoo/owl` and `jsdom` for the local verifier; fixture plans contain only UTF-8 file data.

JSSpector installs these dependencies in a disposable Docker workspace before verification. The product invocation and fix replay run in Docker with networking disabled. The displayed standalone PoC includes the same package manifest and lockfile so it can install its own runtime when run from a clean Odoo checkout.
