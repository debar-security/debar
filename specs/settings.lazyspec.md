> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Settings

How each setting is named and set, and what `debar settings` shows.

## Every Setting Has A Scoped Name, A Type, A Default, A Unit And A Description

- Its name is `<scope>.<setting>`, in lower case with words joined by hyphens, and no two settings share one.
- `debar settings --describe` gives each setting's type, default, unit, what it does, whether a request may set it, and whether it applies live or at restart.
- A setting that bounds a resource also gives what it bounds and how it sizes the machine.

## A Setting Is Set On The Command Line By Its Scoped Name

- `--limits.file-size=10MiB` sets `limits.file-size` to 10 MiB.

## A Setting Is Set In The Settings File Under Its Scope's Table

- `--settings-file FILE` names a TOML file with one table per scope, such as `file-size = "10MiB"` under `[limits]`.
- A switch is a TOML boolean and a count a TOML integer or string; a size, a duration and `unbounded` are strings.

## A Setting Is Set By The Environment Variable Its Name Gives

- The variable is `DEBAR_`, the scope, two underscores and the setting, in upper case with hyphens as underscores: `limits.file-size` is `DEBAR_LIMITS__FILE_SIZE`.

## The Command Line Wins Over The Environment, And The Environment Over The Settings File

- A setting given nowhere keeps its default.

## Sizes And Durations Take Units, And An Unbounded Value Is Written unbounded

- A size takes `B`, `KiB`, `MiB`, `GiB` or `TiB`, and a duration `ms`, `s` or `min`; a number without its unit is refused.
- `unbounded` is accepted only by a setting that may be unbounded, and 0 is never read as unbounded.

## An Unknown Setting Or A Value It Cannot Take Is Refused, Naming It

- On the command line, in the settings file or in a `DEBAR_<SCOPE>__<SETTING>` variable, the refusal names the setting and where it was given, and `debar settings` exits 4 printing no settings.

## debar settings Prints Every Setting's Effective Value And Where It Came From

- Each setting is one line, `<scope>.<setting> = <value>`, followed by its source: the default, the command line, the variable's name or the settings file's path.
- The output is itself a settings file, which read back gives the same values.
