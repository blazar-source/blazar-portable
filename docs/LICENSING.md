# Licensing / Лицензирование

## BLAZAR Portable

The BLAZAR-authored software in this repository is available under the unmodified
[PolyForm Noncommercial License 1.0.0](../LICENSE), SPDX identifier
`PolyForm-Noncommercial-1.0.0`. Preserve the [Required Notice](../NOTICE).
The authoritative terms are the English license text; this guide is a summary.

Personal hobby use, study, research and other permitted noncommercial uses are
free of charge. Modification and redistribution are permitted subject to the
license. Its Noncommercial Organizations clause also grants specified organizations
permitted uses regardless of their funding. This is source-available software,
not OSI-defined open source.

For uses not permitted by PolyForm, obtain a separate written commercial license
from the relevant rights holder before such use. No commercial license is granted
by a donation. Contact the maintainers through the repository for licensing
inquiries; pricing and terms are agreed separately.

## Условия на русском языке

Собственный код BLAZAR Portable распространяется по стандартной лицензии
[PolyForm Noncommercial 1.0.0](../LICENSE). Личное, учебное, любительское
и другое разрешённое некоммерческое использование бесплатно. Доработки
и распространение допустимы на условиях лицензии с сохранением уведомлений.
Для указанных в лицензии некоммерческих организаций, образовательных,
государственных и некоторых других учреждений действует отдельное исключение.
Это краткое пояснение, а не замена английского текста лицензии.

Использование за пределами разрешённых целей, в том числе коммерческое
применение, не покрытое исключениями лицензии, требует отдельного письменного
лицензионного соглашения с правообладателем. По вопросам коммерческого
лицензирования обращайтесь к разработчикам через GitHub. Добровольная
поддержка на Boosty не является приобретением коммерческой лицензии.

## Third-party software / Сторонние компоненты

The project's PolyForm terms apply only to software the BLAZAR rights holders
are entitled to license. They do not replace the licenses of upstream components,
including CPython, MCP SDK, Pillow, Python dependencies, PyInstaller and its
bootloader, Node.js, Playwright, NSIS, and optional external software.
Their respective license terms and any required notices, source offers or other
redistribution obligations must be respected independently.

The previously published private alpha.5 Windows and Linux ZIPs were inspected
read-only: both contain license files for attrs, click, jsonschema, MCP and
Pydantic. The Windows ZIP also contains the Node.js license and a Playwright
archive. This inspection is not a complete redistribution-compliance audit.
In particular, the exact bundled dependency set, transitive/native components,
and completeness of their required notices remain to be verified for a public
binary distribution.

Future builds include the project's LICENSE and NOTICE beside the executable.
The existing private release binaries and their checksums have not been changed
by this licensing update. Complete the third-party redistribution audit before
public distribution of the installers and archives.

License text source:
https://polyformproject.org/licenses/noncommercial/1.0.0
(SPDX text: https://spdx.org/licenses/PolyForm-Noncommercial-1.0.0.html).

## R3 distribution status

Public Windows R3 includes original upstream notices and the component
inventory in the EXE and ZIP. Windows supplies its own UCRT; unused MFC
is excluded. CPython's bundled Microsoft runtime is byte-identical to
the official archive. Read [binary terms](../BINARY_TERMS.txt) and
[third-party notices](THIRD_PARTY_NOTICES.md). Source-only and previous
private binary builds remain distinct. This is not a legal opinion or a
claim that every future dependency may be redistributed.
