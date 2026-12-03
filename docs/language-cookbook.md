# srx authoring cookbook

Start with the [language tutorial](language-tutorial.md) if you haven't created
a project yet. All examples below have corresponding source projects in
[`examples/authoring`](../examples/authoring).

| If you want to… | Use this pattern | Example |
| --- | --- | --- |
| Put one command in a development shell | Select a catalog version and target, use `package_recipe` to get its lazy recipe reference, then `select_command(recipe, "out", "hello")` in `Shell.pkgs`. | [Hello shell](../examples/authoring/hello-shell/main.srx) |
| Publish a package from your own project | Put a `pub fn` factory returning `Recipe` in a module. Export `pub let name = recipe_ref(factory);` once in `main.srx`; share that reference instead of constructing it again. Pin the source by digest and use typed `BuildStep` values to produce a named output. | [Local recipe](../examples/authoring/local/recipes/greeting.srx) |
| Render checked configuration without starting a process | Decode configuration into a `struct`. Use `ConfigFile` in a configuration-only `Service`; leave `commands` and `processes` empty. Use `#[key("external-name")]` for the file's key when it differs from the srx field. | [Local settings](../examples/authoring/local/main.srx) |
| Configure a catalog daemon | Pass the selected package and a settings record to its service adapter, e.g. `pkgs.nginx_settings`. The `PackageRef<C>` determines `C`; a version or variant change can change the settings contract. | [Typed nginx](../examples/authoring/nginx-service/main.srx) |
| Use a package only on supported targets | Branch on the selected `packages.platform.system` or `.libc`, and put the package call inside the supported branch. Use an empty service list when it should be absent. | [Conditional nginx](../examples/authoring/nginx-service/main.srx) |

For a service that has no catalog adapter, bind its declared executable with
`recipe_command(recipe, "name")` in a `ServiceCommand`. Refer to managed files
with `CommandArgument::File` rather than constructing host paths. A
`ServiceProcess` refers to the service command's name; `validators` names
commands to run before publishing the generation. See the
[runnable nginx walkthrough](first-ten-minutes.md) for a custom command and
validator, and [installation profiles](services-profiles.md) for runtime
requirements.

## Troubleshoot a project before building

Run `srx project check .` to report `.srx` source locations and causes. Start
with the first diagnostic in your file: later messages can be consequences of
the same invalid selection. After intentional changes, `srx project lock .`
refreshes the lock; `srx project plan . --output NAME` shows the selected
packages, commands and rendered files without starting anything.

These are common edits to check when working with the examples:

| Diagnostic | What to do |
| --- | --- |
| Unknown record field, e.g. `proxyPas` | Use a field from the selected settings type, such as `proxyPass`. Check the version and variant before copying fields from another example. |
| Static match has no applicable case | Read the requested value and alternatives at the package call. Choose a published version, variant or platform combination; don't add a wildcard to make an unsupported catalog release appear valid. |
| Value does not satisfy a refinement, e.g. `ListenPort` | Use a value in the declared range. For a decoded file, inspect the external key as well as the srx type named by the diagnostic. |
| Unknown or missing key in TOML/YAML | Follow the external key named in the error, not necessarily the srx field name. Use the schema marked in the diagnostic and fill the required key or fix the spelling. |
| The catalog path does not resolve | Follow the diagnostic to the `inputs` locator. Check that `srx-pkgs` is a sibling of the project; correct the locator or put the checkout in the expected place. |
| `Syrox.lock` no longer matches | Review the source or catalog change first. If intentional, lock the catalog checkout with your CLI, then lock the consuming project. A whole-lock mismatch names the lock rather than guessing a line in `main.srx`. |

## Recheck the examples

From this repository root, with a checkout of the catalog:

```sh
SRX=/absolute/path/to/srx bash tests/authoring.sh /path/to/srx-pkgs
```

The check uses the catalog checkout's `HEAD` in a disposable directory; it
doesn't change either checkout. It checks formatting, locks, plans and
diagnostics without building packages or starting services. CI uses a pinned
catalog snapshot for changes and checks the catalog's `main` again on
scheduled runs. Add `--lsp` (requires the Rust toolchain) to exercise the
same candidate's editor protocol against the nginx project.
