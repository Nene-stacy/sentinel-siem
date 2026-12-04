# Starter detection templates

A small, curated selection of community detection templates from
[projectdiscovery/nuclei-templates](https://github.com/projectdiscovery/nuclei-templates),
bundled so SEER's template engine has something to run before anyone
downloads the full pack, and on machines with no internet access.

They are used under the MIT licence; the licence text is in
`LICENSE-nuclei-templates.md` and must stay with these files.

Every one is a plain read-only check: it requests an address and looks at
what comes back. SEER's engine runs only such templates by default.

To get the full pack (several thousand checks), use "Update templates" on
the Vulnerability Assessment page. To add your own checks, put template
files in the `custom` folder of the templates directory.
