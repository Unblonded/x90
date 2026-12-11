#pragma once

// Segoe Fluent Icons code points (Windows 11 system font), as UTF-8 for ImGui labels.
// The glyphs are merged into the UI fonts, so they mix with text: ICON_SEARCH "  Scan".
// Only the icons listed in main.cpp (kIcons) are baked into the font atlas: add new ones there too.
#define ICON_MIN 0xE700
#define ICON_MAX 0xF8FF

#define ICON_SEARCH       "\xee\x9c\xa1" // U+E721
#define ICON_LIST         "\xee\xa3\xbd" // U+E8FD
#define ICON_CHIP         "\xee\xa5\xa4" // U+E964
#define ICON_STAR         "\xee\x9c\xb4" // U+E734
#define ICON_GRID         "\xee\xa0\x8a" // U+E80A
#define ICON_PUZZLE       "\xee\xaa\x86" // U+EA86
#define ICON_LOG          "\xee\xa8\xb7" // U+EA37
#define ICON_CODE         "\xee\xa5\x83" // U+E943
#define ICON_CALC         "\xee\xa3\xaf" // U+E8EF
#define ICON_DOC          "\xee\xa2\xa5" // U+E8A5
#define ICON_HELP         "\xee\xa7\x8e" // U+E9CE
#define ICON_LINK         "\xee\x9c\x9b" // U+E71B
#define ICON_SHIELD       "\xee\xa8\x98" // U+EA18
#define ICON_SHIELD_FILL  "\xee\xa0\xbd" // U+E83D
#define ICON_FORWARD      "\xee\x9c\xaa" // U+E72A
#define ICON_BACK         "\xee\x9c\xab" // U+E72B
#define ICON_UNDO         "\xee\x9e\xa7" // U+E7A7
#define ICON_REFRESH      "\xee\x9c\xac" // U+E72C
#define ICON_PLAY         "\xee\x9d\xa8" // U+E768
#define ICON_PAUSE        "\xee\x9d\xa9" // U+E769
#define ICON_STOP         "\xee\x9c\x9a" // U+E71A
#define ICON_DELETE       "\xee\x9d\x8d" // U+E74D
#define ICON_COPY         "\xee\xa3\x88" // U+E8C8
#define ICON_SAVE         "\xee\x9d\x8e" // U+E74E
#define ICON_OPEN         "\xee\xa3\xa5" // U+E8E5
#define ICON_FOLDER       "\xee\xa2\xb7" // U+E8B7
#define ICON_FOLDER_OPEN  "\xee\xa0\xb8" // U+E838
#define ICON_ADD          "\xee\x9c\x90" // U+E710
#define ICON_SETTINGS     "\xee\x9c\x93" // U+E713
#define ICON_PIN          "\xee\x9c\x98" // U+E718
#define ICON_FLASH        "\xee\xa5\x85" // U+E945
#define ICON_PULSE        "\xee\xa7\x99" // U+E9D9
#define ICON_WARNING      "\xee\x9e\xba" // U+E7BA
#define ICON_ERROR        "\xee\x9e\x83" // U+E783
#define ICON_CHECK        "\xee\x9c\xbe" // U+E73E
#define ICON_INFO         "\xee\xa5\x86" // U+E946
#define ICON_LAYERS       "\xee\xa0\x9e" // U+E81E
#define ICON_EYE          "\xee\x9e\xb3" // U+E7B3
#define ICON_EDIT         "\xee\x9c\x8f" // U+E70F
// (New icons also go in kIcons in main.cpp: only the glyphs listed there are put in the font atlas.)
#define ICON_KEYBOARD    "\xee\x9d\xa5" // U+E765
#define ICON_FILTER       "\xee\x9c\x9c" // U+E71C
#define ICON_FINGERPRINT  "\xee\xa4\xa8" // U+E928
#define ICON_POINTER      "\xee\xa2\xad" // U+E8AD
#define ICON_CHART        "\xee\xa7\x92" // U+E9D2
#define ICON_SPEED        "\xee\xb1\x8a" // U+EC4A
#define ICON_MONITOR      "\xee\x9f\xb4" // U+E7F4
#define ICON_PACKAGE      "\xee\x9e\xb8" // U+E7B8
#define ICON_TEXT         "\xee\xa3\x81" // U+E8C1
#define ICON_SLIDERS      "\xee\xa7\xa9" // U+E9E9
#define ICON_PAGE         "\xee\x9f\x83" // U+E7C3
#define ICON_BOOKS        "\xee\xa3\xb1" // U+E8F1
#define ICON_BOOKMARK     "\xee\xa2\xa4" // U+E8A4
#define ICON_CHEVRON_DOWN "\xee\x9c\x8d" // U+E70D
#define ICON_LOCK         "\xee\x9c\xae" // U+E72E
#define ICON_ARROW_UP     "\xee\x9d\x8a" // U+E74A
#define ICON_ARROW_DOWN   "\xee\x9d\x8b" // U+E74B
#define ICON_GLOBE        "\xee\x9d\xb4" // U+E774
#define ICON_BREAKPOINT   "\xee\x9f\x88" // U+E7C8 (Record: a filled circle)
#define ICON_WIN_MIN      "\xee\xa4\xa1" // U+E921
#define ICON_WIN_MAX      "\xee\xa4\xa2" // U+E922
#define ICON_WIN_RESTORE  "\xee\xa4\xa3" // U+E923
#define ICON_WIN_CLOSE    "\xee\xa2\xbb" // U+E8BB

// Not in the icon font (it has no syringe): main.cpp draws it into the font atlas (DrawCustomIcons).
#define ICON_NEEDLE       "\xee\x80\x81" // U+E001
#define ICON_NEEDLE_CP    0xE001
