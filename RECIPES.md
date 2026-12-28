# Recipes

A recipe file is a list of rules that select which payloads belong to which msvcup package. A payload is a file that Microsoft publishes for the Visual Studio software suite, such as a `.vsix` or `.msi`.

This rule defines a package for Orca, Microsoft's MSI editor:

```
orca-{version} version={version} fileName=Installers/Orca-x86_en-us.msi
```

If the rule is in `orca.txt`, this installs it:

```batch
> msvcup install orca --manifest-update-lazy --add-recipes orca.txt orca-10.0.26100.15
```

msvcup's own packages are defined in the same format. Print their rules with `msvcup print-builtin-recipes`.

## Writing a Rule

1. Find the payload with `msvcup list-payloads`. Each line starts with the package the payload belongs to, or `-` if it doesn't belong to one:

   ```
   -                    channel=vs17-release lang=neutral id=Win11SDK_10.0.26100 version=10.0.26100.15 fileName=Installers\Orca-x86_en-us.msi
   ```

2. Write a rule that matches its `id`, `version` or `fileName`.

3. Run `msvcup list-payloads --add-recipes orca.txt` to check what the rule selects. Those lines now start with your package. A rule that matches nothing isn't an error, so this is how you catch a typo.

## File Format

- The file is UTF-8. UTF-16, which `>` writes by default in Windows PowerShell 5.1, is an error.
- Each line is one rule.
- Blank lines and lines that start with `#` are ignored. A comment can't follow a rule on the same line.
- The file must have at least one rule.

## Rules

```
PACKAGE-VERSION NAME=PATTERN...
```

A payload belongs to `PACKAGE-VERSION` if it matches every `NAME=PATTERN`. A package can have any number of rules, and contains the payloads of all of them.

Fields are separated by spaces or tabs. If a pattern contains a space, put double quotes around the whole field:

```
fxc-{version} version={version} "fileName=Installers/Windows SDK for Windows Store Apps Tools-*"
```

### Package

`PACKAGE` is one of:

- `msvc`, `sdk`, `msbuild`, `diasdk`, `ninja` or `cmake`, to add to one of msvcup's packages.
- A new name of lowercase letters and digits, to define your own package. `autoenv` is reserved.

### Version

`VERSION` is one of:

- `{version}`, which takes the version from the payload. Exactly one of the rule's patterns must contain `{version}` too. One rule then defines a package for each version it finds.
- Digits separated by dots, such as `170` or `1.2`. None of the rule's patterns can contain `{version}`.

### Patterns

`NAME` is `id`, `version` or `fileName`, whose values are shown by `list-payloads`. A rule needs at least one, and can use each one once.

A pattern must match the whole value and is case sensitive, except for:

| In a pattern | Matches |
|---|---|
| `*` | Any characters, including none. Only allowed at the end of a pattern. |
| `{version}` | Digits separated by single dots, such as `14.44.17.14` |
| `{arch}` | `x64`, `x86`, `arm` or `arm64`, in any case. Each `{arch}` in a rule matches on its own. |
| `/` in a `fileName` | `/` or `\`. A `\` in a `fileName` pattern is an error. |

A pattern can't contain a double quote.

`{version}` and `{arch}` take as many characters as they can, even if the rest of the pattern then doesn't match:

| Pattern | Value | Result |
|---|---|---|
| `a.{version}.*` | `a.14.44.Tools` | Matches, the version is `14.44` |
| `a.{version}.*` | `a.14.44.17` | Doesn't match, `{version}` takes all of `14.44.17` |
| `b.{arch}*` | `b.x64.foo` | Matches |
| `b.{arch}*` | `b.x64foo` | Doesn't match, `{arch}` takes `x64foo`, which isn't an arch |

A pattern that could never match because of this, such as `{version}.17`, is an error.

## Which Payloads Can Be Selected

- **One rule per payload**: It's an error for two rules to select the same payload, even if they're for the same package.
- **Languages**: Rules only match payloads with `lang=neutral` or `lang=en-US`.
- **File types**: Only `.vsix`, `.msi` and `.zip` payloads can be installed. For a `.cab`, select the `.msi` that uses it.
- **Overlapping files**: Payloads that contain the same file can't be installed together. For example, the x64 and x86 AddressSanitizer payloads both contain an x86 library.
- **ninja and cmake**: These packages only accept payloads from ninja's and CMake's GitHub releases.

## Adding to a Builtin Package

The rule must produce the same version as msvcup's own rules, otherwise it defines a separate version of the package. For `msvc`, take `{version}` from the `id`. The payload's `version` is a different number:

```
msvc-{version} id=Microsoft.VC.{version}.ASAN.Headers.base
msvc-{version} id=Microsoft.VC.{version}.ASAN.X64.base
```

The vcvars scripts and autoenv only add the directories that the builtin `msvc` and `sdk` rules install to. If your payloads install files anywhere else, add those directories to `INCLUDE`, `LIB` or `PATH` yourself.

## Replacing the Builtin Recipes

To select a payload that a builtin rule already selects, leave out the builtin recipes with `--no-builtin-recipes`. With the `fxc` rule above in `fxc.txt`, this installs `fxc.exe` without the rest of the SDK:

```batch
> msvcup install fxc --manifest-update-lazy --no-builtin-recipes --add-recipes fxc.txt fxc-10.0.26100.15
```

This leaves out every builtin rule. To change some and keep the rest, save them to a file, edit it and pass that instead:

```batch
> msvcup print-builtin-recipes > recipes.txt
> msvcup list --no-builtin-recipes --add-recipes recipes.txt
```

## Options

`install`, `list` and `list-payloads` accept these:

- `--add-recipes FILE`: Add the rules in `FILE`. Can be given more than once.
- `--no-builtin-recipes`: Leave out the builtin recipes. Requires `--add-recipes`.

## Lock File

The lock file records the rules from `--add-recipes` and whether `--no-builtin-recipes` was given. Commit your recipe files with it, and pass the same options every time you install.

If the rules are different, `install` updates the lock file to match the new ones. This means that leaving out `--add-recipes` removes whatever your rules added to a builtin package. Files that are already installed aren't removed, delete the install directory to get rid of them.
