# Windows Direct Syscall Process Reader

**Educational project — Windows Internals & Systems Programming**

## What is this

A user-mode C++17 program for reading the memory of remote processes
using direct system calls (syscalls), bypassing standard WinAPI
functions.

## For whom

- Those studying Windows Internals
- Those familiar with NT kernel internals
- Those interested in user-mode hook bypass techniques

## Key techniques

- Extraction of syscall numbers from ntdll.dll (EAT parsing)
- Direct system calls via dynamically generated stubs
- Handle interception through duplication (NtDuplicateObject)
- PEB traversal for module discovery without hardcoded addresses

## Building

```powershell
cl /EHsc /std:c++17 /O2 syscall-reader.cpp
```

Requirements: MSVC 2019+, Windows 10/11 x64

## Usage

```powershell
syscall-reader.exe --pid 1234
syscall-reader.exe --pid 1234 --verbose
syscall-reader.exe --pid 1234 --no-cache
```

## Disclaimer

Code is written for educational purposes for studying Windows NT architecture.
Use only on your own systems or with explicit permission of the owner.

## License

MIT

---

# Windows Direct Syscall Process Reader

**Образовательный проект — Windows Internals & Systems Programming**

## Что это

User-mode программа на C++17 для чтения памяти удаленных процессов
через прямые системные вызовы (syscalls), минуя стандартные WinAPI
функции.

## Для кого

- Изучающих Windows Internals
- Разбирающихся в работе NT ядра
- Интересующихся техниками обхода user-mode хуков

## Основные техники

- Извлечение syscall-номеров из ntdll.dll (EAT-парсинг)
- Прямые системные вызовы через динамически генерируемые стабы
- Перехват handle'ов через дублирование (NtDuplicateObject)
- Обход PEB для поиска модулей без хардкода адресов

## Сборка

```powershell
cl /EHsc /std:c++17 /O2 syscall-reader.cpp
```

Требования: MSVC 2019+, Windows 10/11 x64

## Использование

```powershell
syscall-reader.exe --pid 1234
syscall-reader.exe --pid 1234 --verbose
syscall-reader.exe --pid 1234 --no-cache
```

## Дисклеймер

Код написан в образовательных целях для изучения архитектуры Windows NT.
Используйте только на своих системах или с явного разрешения владельца.

## Лицензия

MIT
