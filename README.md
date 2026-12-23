# shadowrocket-rules
## Ограничения
Shadowrocket не поддерживает регулярные выражения по домену, поэтому `regexp:` записи из `.dat` файлов при конвертации в `.list` пропускаются. Если regex появится непосредственно в профиле, сборка завершится ошибкой, чтобы не изменить смысл маршрутизации незаметно. `domain:`, `full:`, `keyword:` и CIDR v4/v6 конвертируются один в один.
## Благодарности
- [@x-netloc/shadowrocket-autorules](https://github.com/x-netloc/shadowrocket-autorules) - все скрипты для автосборки
- [@runetfreedom/russia-v2ray-rules-dat](https://github.com/runetfreedom/russia-v2ray-rules-dat) - источник `.dat` файлов
- [@urlesistiana/v2dat](https://github.com/urlesistiana/v2dat) - распаковка `.dat` файлов
