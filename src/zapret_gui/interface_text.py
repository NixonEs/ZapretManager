from PySide6.QtWidgets import (
    QAbstractButton,
    QApplication,
    QComboBox,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QTabWidget,
    QWidget,
)

ENGLISH = {
    "Главная": "Home",
    "Настройки 2.0": "Settings",
    "Списки и исключения": "Lists and exclusions",
    "Диагностика и тесты": "Diagnostics and tests",
    "Справка по функциям": "Help",
    "VPN": "VPN",
    "Внешний вид": "Appearance",
    "Цветовая тема": "Color theme",
    "Язык интерфейса": "Interface language",
    "Тёмная": "Dark",
    "Чёрная OLED": "OLED black",
    "Индиго": "Indigo",
    "Сливовая": "Plum",
    "Настройки Zapret 2.0.0": "Zapret 2.0.0 settings",
    "Панель управления": "Dashboard",
    "Сворачивать в трей": "Minimize to tray",
    "Запустить от админа": "Run as administrator",
    "Быстрый тест": "Quick test",
    "Обновить": "Refresh",
    "Автоподбор": "Find best strategy",
    "Запустить диагностику": "Run diagnostics",
    "Диагностика, тесты и обновления": "Diagnostics, tests and updates",
    "Проверка системы и конфликтов": "System and conflict checks",
    "Собрать сетевой журнал": "Collect network log",
    "Открыть сетевой журнал": "Open network log",
    "Сменить папку Zapret...": "Change Zapret folder…",
    "Служба:": "Service:",
    "Включить VPN": "Connect VPN",
    "Выключить VPN": "Disconnect VPN",
    "Подключение VPN…": "Connecting VPN…",
    "выберите профиль": "choose a profile",
    "Выбранный профиль": "Selected profile",
    "Ядро VPN (sing-box-lx)": "VPN core (sing-box-lx)",
    "Скачать ядро с GitHub": "Download core from GitHub",
    "Обновить до sing-box-lx": "Upgrade to sing-box-lx",
    "Установлено": "Installed",
    "Удалить ядро": "Remove core",
    "Из файлов": "From files",
    "Подписки и ссылки": "Subscriptions and links",
    "Импорт файла": "Import file",
    "Добавить ссылку или подписку": "Add link or subscription",
    "Обновить подписку": "Refresh subscription",
    "Удалить профиль": "Remove profile",
    "Расширенные настройки профиля…": "Advanced profile settings…",
    "Автоподбор сервера того же протокола": "Automatically select a server using the same protocol",
    "Маршрутизация": "Routing",
    "Весь трафик": "Full tunnel",
    "Гибрид · Zapret + VPN": "Hybrid · Zapret + VPN",
    "Только мой список": "Only my list",
    "Фильтровать рекламу через AdGuard DNS": "Filter ads with AdGuard DNS",
    "Направлять исключения напрямую": "Route exclusions directly",
    "Приложения напрямую": "Direct apps",
    "Сайты напрямую": "Direct sites",
    "Подсети напрямую": "Direct subnets",
    "Всегда через VPN": "Always through VPN",
    "Из запущенных…": "Running apps…",
    "Выбрать EXE…": "Choose EXE…",
    "Список прямых сайтов по умолчанию…": "Default direct sites…",
    "VPN только для проверенных недоступных сайтов": "Use VPN for sites that fail the precheck",
    "Включая поддомены": "Include subdomains",
    "Добавить адреса": "Add addresses",
    "Добавить приложения": "Add apps",
    "Удалить": "Remove",
    "с поддоменами": "with subdomains",
    "только домен": "exact domain",
    "Домены, ссылки или IP — по одному в строке": "One domain, URL or IP per line",
    "Имена приложений — по одному в строке": "One app name per line",
    "Отдельные серверы": "Individual servers",
    "Запущенные приложения": "Running apps",
    "Поиск по имени, PID или пути": "Search by name, PID or path",
    "Процесс": "Process",
    "Экземпляры": "Instances",
    "Память": "Memory",
    "Путь к EXE": "Executable path",
    "Обновить список": "Refresh list",
    "Добавить выбранные": "Add selected",
    "Отмена": "Cancel",
    "Выбрано": "Selected",
    "МБ": "MB",
    "Недоступен": "Unavailable",
    "Исключения": "Exclusions",
    "Запустить": "Start",
    "Остановить": "Stop",
    "Перезапустить": "Restart",
    "Сохранить": "Save",
    "Открыть": "Open",
    "Настроить": "Configure",
    "Открыть в Telegram": "Open in Telegram",
}

TATAR = {
    "Главная": "Баш бит",
    "Настройки 2.0": "Көйләүләр",
    "Списки и исключения": "Исемлекләр һәм искәрмәләр",
    "Диагностика и тесты": "Диагностика һәм сынаулар",
    "Справка по функциям": "Ярдәм",
    "VPN": "VPN",
    "Внешний вид": "Тышкы күренеш",
    "Цветовая тема": "Төс темасы",
    "Язык интерфейса": "Интерфейс теле",
    "Тёмная": "Караңгы",
    "Чёрная OLED": "Кара OLED",
    "Индиго": "Индиго темасы",
    "Сливовая": "Слива төсе",
    "Настройки Zapret 2.0.0": "Zapret 2.0.0 көйләүләре",
    "Панель управления": "Идарә тактасы",
    "Сворачивать в трей": "Система өлкәсенә җыярга",
    "Запустить от админа": "Администратор булып җибәрү",
    "Быстрый тест": "Тиз сынау",
    "Обновить": "Яңарту",
    "Автоподбор": "Автоматик сайлау",
    "Запустить диагностику": "Диагностиканы башлау",
    "Диагностика, тесты и обновления": "Диагностика, сынаулар һәм яңартулар",
    "Проверка системы и конфликтов": "Системаны һәм каршылыкларны тикшерү",
    "Собрать сетевой журнал": "Челтәр журналын җыю",
    "Открыть сетевой журнал": "Челтәр журналын ачу",
    "Сменить папку Zapret...": "Zapret папкасын алыштыру…",
    "Служба:": "Хезмәт:",
    "Включить VPN": "VPN кабызу",
    "Выключить VPN": "VPN сүндерү",
    "Подключение VPN…": "VPN тоташа…",
    "выберите профиль": "профильне сайлагыз",
    "Выбранный профиль": "Сайланган профиль",
    "Ядро VPN (sing-box-lx)": "VPN үзәге (sing-box-lx)",
    "Скачать ядро с GitHub": "GitHub-тан үзәкне йөкләү",
    "Обновить до sing-box-lx": "sing-box-lx-ка яңарту",
    "Установлено": "Урнаштырылган",
    "Удалить ядро": "Үзәкне бетерү",
    "Из файлов": "Файллардан",
    "Подписки и ссылки": "Язылулар һәм сылтамалар",
    "Импорт файла": "Файлны импортлау",
    "Добавить ссылку или подписку": "Сылтама яки язылу өстәү",
    "Обновить подписку": "Язылуны яңарту",
    "Удалить профиль": "Профильне бетерү",
    "Расширенные настройки профиля…": "Профильнең өстәмә көйләүләре…",
    "Автоподбор сервера того же протокола": "Шул ук протокол серверын автоматик сайлау",
    "Маршрутизация": "Маршрутлаштыру",
    "Весь трафик": "Бөтен трафик",
    "Гибрид · Zapret + VPN": "Катнаш режим · Zapret + VPN",
    "Только мой список": "Минем исемлек кенә",
    "Фильтровать рекламу через AdGuard DNS": "AdGuard DNS аша рекламаны сөзү",
    "Направлять исключения напрямую": "Искәрмәләрне турыдан-туры җибәрү",
    "Приложения напрямую": "Турыдан-туры кушымталар",
    "Сайты напрямую": "Турыдан-туры сайтлар",
    "Подсети напрямую": "Турыдан-туры өстәмә челтәрләр",
    "Всегда через VPN": "Һәрвакыт VPN аша",
    "Из запущенных…": "Эшләп торганнардан…",
    "Выбрать EXE…": "EXE сайлау…",
    "Список прямых сайтов по умолчанию…": "Турыдан-туры сайтларның төп исемлеге…",
    "VPN только для проверенных недоступных сайтов": "VPN — тикшерелгән, ачылмаган сайтлар өчен генә",
    "Включая поддомены": "Асдоменнарны да кертеп",
    "Добавить адреса": "Адреслар өстәү",
    "Добавить приложения": "Кушымталар өстәү",
    "Удалить": "Бетерү",
    "с поддоменами": "асдоменнар белән",
    "только домен": "домен гына",
    "Домены, ссылки или IP — по одному в строке": "Һәр юлга бер домен, сылтама яки IP",
    "Имена приложений — по одному в строке": "Һәр юлга бер кушымта исеме",
    "Отдельные серверы": "Аерым серверлар",
    "Запущенные приложения": "Эшләп торган кушымталар",
    "Поиск по имени, PID или пути": "Исем, PID яки юл буенча эзләү",
    "Процесс": "Процесс",
    "Экземпляры": "Нөсхәләр",
    "Память": "Хәтер",
    "Путь к EXE": "EXE юлы",
    "Обновить список": "Исемлекне яңарту",
    "Добавить выбранные": "Сайланганнарны өстәү",
    "Отмена": "Баш тарту",
    "Выбрано": "Сайланды",
    "МБ": "МБ",
    "Недоступен": "Кереп булмый",
    "Исключения": "Искәрмәләр",
    "Запустить": "Җибәрү",
    "Остановить": "Туктату",
    "Перезапустить": "Яңадан җибәрү",
    "Сохранить": "Саклау",
    "Открыть": "Ачу",
    "Настроить": "Көйләү",
    "Открыть в Telegram": "Telegram-да ачу",
}

TRANSLATIONS = {"en": ENGLISH, "tt": TATAR}
CANONICAL = {
    value: key
    for table in TRANSLATIONS.values()
    for key, value in table.items()
    if value != key
}


def tr(text):
    app = QApplication.instance()
    language = app.property("interface_language") if app else "ru"
    return TRANSLATIONS.get(language, {}).get(text, text)


def translate_widgets(root, language):
    dictionary = TRANSLATIONS.get(language, {})

    def translate(text):
        for arrow in ("▾  ", "▸  "):
            if text.startswith(arrow):
                return arrow + translate(text[len(arrow) :])
        source = text if text in ENGLISH or text in TATAR else CANONICAL.get(text, text)
        return dictionary.get(source, source)

    for widget in root.findChildren(QWidget):
        if isinstance(widget, (QLabel, QAbstractButton)):
            widget.setText(translate(widget.text()))
        elif isinstance(widget, QComboBox) and widget.property("translate_items"):
            for index in range(widget.count()):
                widget.setItemText(index, translate(widget.itemText(index)))
        elif isinstance(widget, QLineEdit):
            widget.setPlaceholderText(translate(widget.placeholderText()))
        elif isinstance(widget, QPlainTextEdit):
            ph = widget.placeholderText()
            if ph:
                widget.setPlaceholderText(translate(ph))
        elif isinstance(widget, QTabWidget):
            for index in range(widget.count()):
                widget.setTabText(index, translate(widget.tabText(index)))
