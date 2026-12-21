# NEXUS tester kit

Use this kit to practice uploading a Python manifest and a CycloneDX SBOM. It contains package names and version numbers only; no application code is included.

`requirements-intentionally-vulnerable.txt` and `sbom-intentionally-vulnerable.cdx.json` deliberately use old versions covered by public advisories: urllib3 1.26.3 is affected by [PYSEC-2021-59](https://osv.dev/vulnerability/PYSEC-2021-59) (fixed in that advisory at 1.26.4), and Django 2.2.12 is affected by [PYSEC-2020-32](https://osv.dev/vulnerability/PYSEC-2020-32) (fixed in that advisory at 2.2.13). These historical fixed versions are advisory-specific and are not a statement that they are currently supported or free of later advisories.

Do not install these packages into a real project. NEXUS only reads the supplied inventory and asks public advisory services about the package versions. Current feed contents may change; unavailable network or advisory metadata can produce warnings or `unknown` results.

The SBOM also includes declared relationships from requests to urllib3, certifi, charset-normalizer, and idna. Upload it to see relationships in the graph panel. The SBOM application root is metadata; the current NEXUS package graph displays library components only.
