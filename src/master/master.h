#pragma once
// x90 master: an IDE for whole script projects, laid out like Visual Studio. A project (<name>.x90proj) lists
// its files in filters ("Header Files", "Source Files", ...) the way a .vcxproj does, and builds them into
// one DLL with x90's hook library (memhook.h): HOOKs, Print, Mem, Checkbox and the rest, in as many files
// as you like. The DLL hooks by itself, so any injector can load it; x90 master loads it too (F5), unloads
// it (Shift+F5), and shows what it prints.
//
// It runs as x90.exe --master [project], in a window and process of its own (x90 stays one file).
#include "app/appshell.h"
#include "code/cpphook.h"
#include "core/target.h"
#include "ui/glass.h"

#include <atomic>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

// A compiler error or warning from the last build (or the live check of an open file).
struct MasterProblem
{
    std::string file; // full path ("" if none)
    int line = 0;
    bool error = true;
    std::string text;
    std::string code;     // "C2065", "LNK2019", ""
    bool live = false;    // from the check while typing, not the build
};

class MasterApp : public AppShell
{
public:
    explicit MasterApp(std::string openPath = "");
    ~MasterApp() override;
    void Init(void* hwnd, ImFont* uiFont, ImFont* monoFont) override;
    void Frame() override;
    bool WantsQuit() const override { return m_quit; }
    void RequestQuit() override;
    void Background() override {}
    void FlushPendingSaves() override;

private:
    // ------------------------------------------------------------------ project
    struct ProjFile
    {
        std::string path;   // full
        std::string filter; // "Source Files", "Source Files\Hooks", "" (directly under the project)
    };
    struct Project
    {
        std::string dir;      // the folder (no trailing slash)
        std::string file;     // dir\<name>.x90proj
        std::string name;     // the DLL's name: bin\<name>.dll
        std::string target;   // the game's exe name ("game.exe")
        bool smallDll = false;
        bool warnings = true;
        int menuKey = 0x2D;   // Insert
        std::string includeDirs, libDirs, libs, defines; // ';'-separated, relative to dir or absolute
        std::vector<std::string> filters;
        std::vector<ProjFile> files;
        std::string vcxproj, sln; // full paths, when the project was made from a Visual Studio one
    };
    bool OpenProject(const std::string& path);    // a .x90proj, .sln / .slnx / .vcxproj, or a folder (made a project if it isn't one)
    // Makes (or refreshes) <project>.x90proj next to a .vcxproj from its files, filters and settings, then opens it.
    bool ImportVcxproj(const std::string& vcxproj, const std::string& sln);
    struct SlnChoice { std::string name, path; };
    std::vector<SlnChoice> m_slnChoices; // a solution with several C++ projects: the one to open
    std::string m_slnPath;
    bool m_openPickSln = false;
    bool CreateProject(const std::string& parent, const std::string& name, const std::string& target, std::string& error);
    void CloseProject();
    void SaveProject();
    std::string OutDll() const;  // dir\bin\<name>.dll
    std::string WorkDir() const; // dir\.x90 (intermediates, session, HOOK recipes)
    ProjFile* FindItem(const std::string& path);
    std::string DefaultFilter(const std::string& path) const;
    void AddFilter(const std::string& name);
    void SortFiles();
    bool AddItem(const std::string& path, const std::string& filter);

    // ------------------------------------------------------------------ files
    struct Node
    {
        std::string name, path; // path: full
        bool dir = false;
        std::vector<Node> kids;
    };
    void ScanTree(); // the folder on disk, for Show All Files
    void ScanDir(Node& n, int depth);
    std::vector<std::string> ProjectFiles(bool sourcesOnly) const; // full paths
    std::string Rel(const std::string& full) const;             // relative to the project folder when inside it

    struct Tab
    {
        std::string path;           // full
        std::string text, saved;    // in the editor / on disk
        FILETIME stamp{};           // the file's last write when read or saved
        int markLine = 0;           // red band: a build error
        bool scrollToMark = false;
        bool select = false;        // bring to front next frame
        std::unique_ptr<CppLinter> lint;
        bool Dirty() const { return text != saved; }
    };
    // Opens (or brings forward) a file; `line` puts the caret there, `error` marks it red too.
    Tab* OpenFile(const std::string& path, int line = 0, bool error = false);
    bool SaveTab(Tab& t);
    bool SaveAll();
    void CloseTab(size_t i);
    void ReloadChangedTabs();
    void SaveSession();
    void LoadSession();
    bool AnyDirty() const;

    // ------------------------------------------------------------------ build / run
    void StartBuild(bool thenInject);
    void FinishBuild();
    void Clean();
    bool PrepareSites(std::string& header, std::string& notes, std::string& error);
    void LoadRecipes();
    void SaveRecipes();
    void ParseProblems(const std::string& log);
    void Inject();
    void Unload();
    void TailGameLog();

    // ------------------------------------------------------------------ UI
    enum class SelKind { None, Solution, Project, Filter, File, DiskFile };
    void DrawMenuBar();
    void DrawToolbar();
    void DrawStatusBar();
    void DrawStartPage();
    void DrawSolutionExplorer();
    void DrawFilter(const std::string& filter);
    void DrawFileItem(ProjFile& f);
    bool RowHidden(); // a tree row scrolled out of view: its space is taken, nothing drawn
    bool Missing(const std::string& path); // not on disk (checked once a second, not every frame)
    std::unordered_map<std::string, bool> m_missing;
    double m_missingAt = 0;
    float m_rowH = 0;
    void DrawDiskNode(Node& n);
    void ItemMenu(SelKind kind, const std::string& id);
    void DrawProperties();
    void DrawEditor();
    void DrawNavBar(Tab& t);
    void DrawOutput();
    void DrawErrorList();
    void DrawFind();
    void DrawPropertyPages();
    void DrawAddNewItem();
    void DrawPopups();
    void Shortcuts();
    void BuildLayout(unsigned dockId);
    void LoadPrefs();
    void SavePrefs();
    void AddRecent(const std::string& file);
    void Log(const std::string& s);
    void AddExisting(const std::string& filter);
    void RenameFilter(const std::string& from, const std::string& to);
    void RemoveFilter(const std::string& name);
    void Select(SelKind kind, const std::string& id) { m_selKind = kind; m_selId = id; }

    void* m_hwnd = nullptr;
    ImFont* m_mono = nullptr;
    bool m_quit = false, m_quitAsked = false;
    std::string m_openPath;

    bool m_haveProject = false;
    Project m_proj;
    Node m_tree;
    double m_treeAt = 0;
    std::vector<std::unique_ptr<Tab>> m_tabs;
    int m_active = -1;
    int m_closing = -1;          // tab waiting on Save / Discard
    double m_stampAt = 0;
    std::vector<std::string> m_recent;

    // Solution Explorer
    SelKind m_selKind = SelKind::None;
    std::string m_selId;         // the filter's name or the file's full path
    bool m_showAllFiles = false;
    char m_solSearch[128] = {};
    bool m_collapseAll = false;
    std::string m_renaming;      // inline rename in the tree: the item being renamed (path, or "filter:<name>")
    char m_renameBuf[260] = {};
    bool m_renameFocus = false;

    // build
    CppHook m_builder{ 0x6D00 };
    std::thread m_buildThread;
    std::atomic<bool> m_building{ false };
    std::atomic<bool> m_buildDone{ false };
    bool m_buildOk = false, m_injectAfter = false;
    std::string m_buildLog;
    double m_buildStart = 0;
    std::string m_buildState = "Ready"; // the status bar's text
    std::vector<MasterProblem> m_problems;
    std::map<std::string, CppHook::SiteRecipe> m_recipes; // by HOOK text, kept in .x90\recipes.txt
    std::string m_output; // build output and notes
    bool m_scrollOutput = false;
    int m_outputTab = 0;  // 0 build, 1 game
    bool m_errShowErr = true, m_errShowWarn = true;
    int m_errScope = 0;   // 0 build + IntelliSense, 1 build only
    char m_errSearch[128] = {};

    // target
    std::thread m_pollThread;
    std::atomic<bool> m_pollStop{ false };
    std::mutex m_pollLock;
    std::string m_pollName;        // the exe name the poller looks for
    std::string m_pollDll;         // and our DLL's file name in it
    DWORD m_targetPid = 0;         // running copy of the target (0 = not running)
    std::vector<std::string> m_loadedHere; // paths of the project's DLL loaded in m_targetPid
    std::vector<ProcessInfo> m_procList;   // for the game picker
    std::string m_injected;        // full path of the copy we last injected
    DWORD m_injectedPid = 0;
    std::string m_gameLog;
    uint64_t m_gameLogPos = 0;
    double m_tailAt = 0;
    bool m_scrollGame = false;

    // find in files
    char m_findText[256] = {};
    bool m_findCase = false;
    struct Hit { std::string file; int line = 0; std::string text; };
    std::vector<Hit> m_hits;
    bool m_focusFind = false;

    // windows and dialogs
    bool m_showSolution = true, m_showProps = true, m_showOutput = true;
    bool m_showFind = false, m_showProblems = true;
    const char* m_selectTab = nullptr; // a docked window to bring to the front of its tab group
    bool m_openNewProject = false, m_openNewFilter = false, m_openRemove = false, m_openQuickOpen = false;
    bool m_openPages = false, m_openAddNew = false, m_openPickGame = false;
    bool m_captureMenuKey = false;
    char m_nameBuf[260] = {}, m_locBuf[520] = {}, m_targetBuf[260] = {};
    std::string m_popupFilter;  // the filter New Item / New Filter / Existing Item go into
    std::string m_popupPath;    // what Remove acts on (path, or "filter:<name>")
    std::string m_popupError;
    int m_newTemplate = 0;
    char m_quickBuf[260] = {};
    int m_quickSel = 0;
    Project m_pages;            // Property Pages: the copy being edited
    int m_pagesSection = 0;
    char m_startSearch[128] = {};
    bool m_layoutInit = false, m_forceLayout = false;
};
