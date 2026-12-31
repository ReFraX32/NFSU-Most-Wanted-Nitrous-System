#define NOMINMAX
#include <windows.h>
#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <thread>

// ============================================================================
// Speed.exe (Need for Speed: Underground 1) static addresses.
// Recovered by static reverse engineering and cross-checked against multiple
// call sites in the game itself. RVAs are relative to the Speed.exe module
// base (image base 0x400000).
//
// Race/world manager (global pointer, RVA 0x3361F8):
//   mgr + 0x18          int    number of car entities
//   mgr + 0x28 + i*4    DWORD  car entity pointer [i]
// Each entity carries a short id at +0x0A. The local player's entity has
// id 0; AI and remote racers use 100+ (verified live in memory). The game's
// own id global at RVA 0x2FBF18 stays -1 in offline play and must not be
// used for the lookup.
//
// Car entity (the object in the manager array):
//   +0x0A        short  entity id (matched against the local player id)
//   +0x3D4       float  speed in m/s (the exact value the HUD speedometer
//                        multiplies by 3.6 for km/h or 2.237 for mph)
//   +0x3F0       int    nitrous capacity in fixed-point units
//                        (0x7FFFFFFF sentinel = no nitrous / infinite)
//   +0x3F4       int    nitrous drain per tick while boosting
//   +0x3F8       int    nitrous current amount in fixed-point units
//   +0x3FC       int    boost-active reference (nonzero while boosting)
// Fixed-point scale in the game code is 0.00025 (4000 units = 1 second of
// boost). The game's own code reads/writes these ints through fild/fistp.
//
// Options menu UI (MU_Options_PC.fng & MU_PauseOptions_PC.fng):
//   Both screens dispatch row input messages to a __thiscall callback array:
//     Main Menu  (this + 0x40 + (slot - 1) * 4), label prefix at this + 0x42C
//     Pause Menu (this + 0x48 + (slot - 1) * 4), label prefix at this + 0x21D
//   Each row receives:
//     0x9120409E = Right arrow / button click
//     0xB5971BF1 = Left  arrow / button click
//   Main Menu Car Options builder  (RVA 0x0D2820): loops at 0x0D2B93/0x0D2F01
//     enable rows 1..2, then call 0x0D0030 at 0x0D2F4B for row 2 (Stability).
//   Pause Menu Car Options builder (RVA 0x0C1DC0, called at RVA 0x0C133B):
//     normal branch populates rows 1..2 (Transmission, Stability Control);
//     alt branch ([0x38A344] != 0 || [0x3361A8] != 0) populates row 1 (Damage).
//
// Other globals:
//   RVA 0x3041C4  byte   pause flag (1 = paused), see FUN_004057c0
//   RVA 0x38A3F5  byte   metric units option (1 = HUD shows km/h)
// ============================================================================
namespace game {
    constexpr uintptr_t WORLD_MANAGER_PTR     = 0x3361F8;
    constexpr uintptr_t PAUSE_FLAG            = 0x3041C4;

    constexpr intptr_t  ENT_ID                = 0x0A;
    constexpr intptr_t  ENT_SPEED_MS          = 0x3D4;
    constexpr intptr_t  ENT_NITRO_MAX         = 0x3F0;
    constexpr intptr_t  ENT_NITRO_CURRENT     = 0x3F8;
    constexpr intptr_t  ENT_NITRO_BOOSTED     = 0x3FC;

    constexpr int NITRO_NO_SENTINEL = 0x7FFFFFFF;
    constexpr int MAX_ENTITIES      = 8;

    // Frontend option helpers (RVAs from 0x400000)
    constexpr uintptr_t FN_FENG_SET_STRING    = 0x0F67F0; // eax=pkgName, edx=objName, [esp+4]=str (cdecl)
    constexpr uintptr_t FN_GET_LOCALIZED_STR  = 0x19FB80; // edx=hash -> eax=const char*
    constexpr uintptr_t FN_PLAY_FE_SOUND      = 0x0F8340; // eax=soundId, [esp+4]=pkgName (cdecl)

    // Main Menu Options (MU_Options_PC.fng)
    constexpr uintptr_t MM_CAR_LOOP1_CMP      = 0x0D2B93; // 83 F8 02 -> cmp eax, 4
    constexpr uintptr_t MM_CAR_LOOP2_CMP      = 0x0D2F01; // 83 F8 02 -> cmp eax, 4
    constexpr uintptr_t MM_CAR_TAIL_CALL      = 0x0D2F4B; // E8 E0 D0 FF FF -> call 0x4D0030
    constexpr uintptr_t FN_MM_DRAW_STABILITY  = 0x0D0030; // __thiscall(screen)
    constexpr intptr_t  MM_OFF_PKG_NAME       = 0x0C;
    constexpr intptr_t  MM_OFF_CALLBACKS      = 0x40;
    constexpr intptr_t  MM_OFF_LABEL_PREFIX   = 0x42C;

    // Pause Menu Options (MU_PauseOptions_PC.fng)
    constexpr uintptr_t PM_CAR_CALL           = 0x0C133B; // E8 80 0A 00 00 -> call 0x4C1DC0
    constexpr uintptr_t FN_PM_CAR_BUILDER     = 0x0C1DC0; // esi=screen
    constexpr uintptr_t FN_PM_SHOW_SLOT       = 0x0C13B0; // ebx=screen, stack(slot, showData), ret 8
    constexpr uintptr_t FN_PM_SHOW_ARROWS     = 0x0C1470; // ebx=slot, stack(screen), ret 4
    constexpr uintptr_t PM_ALT_FLAG_1         = 0x38A344; // byte
    constexpr uintptr_t PM_ALT_FLAG_2         = 0x3361A8; // uint32_t
    constexpr intptr_t  PM_OFF_PKG_NAME       = 0x0C;
    constexpr intptr_t  PM_OFF_CALLBACKS      = 0x48;
    constexpr intptr_t  PM_OFF_LABEL_PREFIX   = 0x21D;

    // Option input messages and sound IDs
    constexpr uint32_t MSG_OPT_RIGHT          = 0x9120409E;
    constexpr uint32_t MSG_OPT_LEFT           = 0xB5971BF1;
    constexpr uint32_t SOUND_OPT_RIGHT        = 0x0A;
    constexpr uint32_t SOUND_OPT_LEFT         = 0x0B;

    // Localized On / Off hashes used by Stability Control
    constexpr uint32_t HASH_ON                = 0xE7286E8D;
    constexpr uint32_t HASH_OFF               = 0x9B3A5569;

    static bool Readable(const void* p, size_t len) {
        return p != nullptr && !IsBadReadPtr(p, len);
    }

    static bool IsGamePaused(uintptr_t base) {
        const uint8_t* flag = reinterpret_cast<const uint8_t*>(base + PAUSE_FLAG);
        return Readable(flag, 1) && *flag == 1;
    }

    // Resolves the local player's car entity for this frame, or 0.
    // The local player is the entity carrying short id 0 (AI/remote use
    // 100+); if the id layout ever differs, fall back to the first entity.
    static uintptr_t FindPlayerEntity(uintptr_t base) {
        uintptr_t* mgrPtr = reinterpret_cast<uintptr_t*>(base + WORLD_MANAGER_PTR);
        if (!Readable(mgrPtr, 4)) return 0;

        uintptr_t mgr = *mgrPtr;
        if (mgr == 0 || !Readable(reinterpret_cast<const void*>(mgr + 0x18), 8)) return 0;

        int count = *reinterpret_cast<int*>(mgr + 0x18);
        if (count <= 0 || count > MAX_ENTITIES) return 0;

        uintptr_t entries = mgr + 0x28;
        if (!Readable(reinterpret_cast<const void*>(entries), count * 4)) return 0;

        uintptr_t first = 0;
        for (int i = 0; i < count; ++i) {
            uintptr_t ent = *reinterpret_cast<uintptr_t*>(entries + i * 4);
            if (ent == 0) continue;
            if (!Readable(reinterpret_cast<const void*>(ent + ENT_ID), 2)) continue;
            if (first == 0) first = ent;
            if (*reinterpret_cast<short*>(ent + ENT_ID) == 0) {
                first = ent;
                break;
            }
        }
        if (first == 0) return 0;
        if (!Readable(reinterpret_cast<const void*>(first + ENT_NITRO_CURRENT), 0x10)) return 0;
        return first;
    }
}

static uintptr_t g_gameBase = 0;
static std::wstring g_iniPath;
static std::atomic<bool> g_modEnabled{ true };
static std::atomic<bool> g_fastRefill{ false };
static int g_pauseNitrousSlot = 3;
static int g_pauseFastRefillSlot = 4;

static void SaveBoolSetting(const wchar_t* key, bool value) {
    if (g_iniPath.empty()) return;
    WritePrivateProfileStringW(L"Settings", key, value ? L"1" : L"0", g_iniPath.c_str());
}

static void LoadConfig(const std::wstring& iniPath) {
    wchar_t buffer[16] = { 0 };

    DWORD attrs = GetFileAttributesW(iniPath.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        FILE* f;
        _wfopen_s(&f, iniPath.c_str(), L"w, ccs=UTF-8");
        if (f) {
            fwprintf(f,
                L"; NFSU Most Wanted Nitrous System Configuration\n"
                L"; ================================================\n"
                L"\n"
                L"[Settings]\n"
                L"\n"
                L"Enabled       = 1    ; Enables or disables the Most Wanted nitrous refill system. (0 = Off, 1 = On)\n"
                L"FastRefill    = 0    ; Speeds up nitrous refill and shortens cooldown after use.  (0 = Off, 1 = On)\n"
            );
            fclose(f);
        }
        else {
            g_modEnabled.store(true);
            g_fastRefill.store(false);
            return;
        }
    }

    GetPrivateProfileStringW(L"Settings", L"Enabled", L"1", buffer, 16, iniPath.c_str());
    g_modEnabled.store(wcstol(buffer, nullptr, 10) != 0);

    GetPrivateProfileStringW(L"Settings", L"FastRefill", L"0", buffer, 16, iniPath.c_str());
    g_fastRefill.store(wcstol(buffer, nullptr, 10) != 0);
}

// ============================================================================
// Native Speed.exe Car Options menu integration
// ============================================================================
static __declspec(naked) const char* __cdecl CallGetLocalizedStr(uintptr_t fn, uint32_t hash) {
    __asm {
        push ebx
        push esi
        push edi
        mov ecx, [esp + 16]   // fn
        mov edx, [esp + 20]   // hash
        call ecx
        pop edi
        pop esi
        pop ebx
        ret
    }
}

static __declspec(naked) void __cdecl CallFEngSetString(uintptr_t fn, const char* pkgName,
                                                        const char* objName, const char* text) {
    __asm {
        push ebx
        push esi
        push edi
        mov ecx, [esp + 16]   // fn
        mov eax, [esp + 20]   // pkgName
        mov edx, [esp + 24]   // objName
        push dword ptr [esp + 28] // text (esp shifts +4 after push, so original esp+28)
        call ecx
        add esp, 4
        pop edi
        pop esi
        pop ebx
        ret
    }
}

static __declspec(naked) void __cdecl CallPlayMenuSound(uintptr_t fn, const char* pkgName, uint32_t soundId) {
    __asm {
        push ebx
        push esi
        push edi
        mov ecx, [esp + 16]   // fn
        mov eax, [esp + 24]   // soundId
        push dword ptr [esp + 20] // pkgName
        call ecx
        add esp, 4
        pop edi
        pop esi
        pop ebx
        ret
    }
}

static __declspec(naked) void __cdecl CallPauseShowSlot(uintptr_t fn, uintptr_t screen, int slot, int showData) {
    __asm {
        push ebx
        push esi
        push edi
        mov ecx, [esp + 16]   // fn
        mov ebx, [esp + 20]   // screen
        push dword ptr [esp + 28] // showData
        push dword ptr [esp + 28] // slot (original esp+24, shifted +4 by previous push)
        call ecx
        pop edi
        pop esi
        pop ebx
        ret
    }
}

static __declspec(naked) void __cdecl CallPauseShowArrows(uintptr_t fn, uintptr_t screen, int slot) {
    __asm {
        push ebx
        push esi
        push edi
        mov ecx, [esp + 16]   // fn
        mov ebx, [esp + 24]   // slot
        push dword ptr [esp + 20] // screen
        call ecx
        pop edi
        pop esi
        pop ebx
        ret
    }
}

static const char* GetOnOffString(bool on) {
    const char* result = CallGetLocalizedStr(
        g_gameBase + game::FN_GET_LOCALIZED_STR,
        on ? game::HASH_ON : game::HASH_OFF);
    if (result != nullptr && result[0] != '\0') {
        return result;
    }
    return on ? "On" : "Off";
}

static void FEngSetString(const char* pkgName, const char* objName, const char* text) {
    if (pkgName == nullptr || objName == nullptr || text == nullptr) return;
    CallFEngSetString(g_gameBase + game::FN_FENG_SET_STRING, pkgName, objName, text);
}

static void PlayMenuSound(const char* pkgName, uint32_t soundId) {
    if (pkgName == nullptr) return;
    CallPlayMenuSound(g_gameBase + game::FN_PLAY_FE_SOUND, pkgName, soundId);
}

static void PauseShowSlot(uintptr_t screen, int slot, int showData) {
    CallPauseShowSlot(g_gameBase + game::FN_PM_SHOW_SLOT, screen, slot, showData);
}

static void PauseShowArrows(uintptr_t screen, int slot) {
    CallPauseShowArrows(g_gameBase + game::FN_PM_SHOW_ARROWS, screen, slot);
}

static void DrawOptionRow(uintptr_t screen, intptr_t pkgOff, intptr_t prefixOff,
                          int slot, const char* label, bool value) {
    const char* pkgName = *reinterpret_cast<const char* const*>(screen + pkgOff);
    const char* prefix = reinterpret_cast<const char*>(screen + prefixOff);
    if (pkgName == nullptr || prefix == nullptr) return;

    char objName[32];
    std::snprintf(objName, sizeof(objName), "%s%1d", prefix, slot);
    FEngSetString(pkgName, objName, label);

    std::snprintf(objName, sizeof(objName), "OptionData_%1d", slot);
    FEngSetString(pkgName, objName, GetOnOffString(value));
}

static void HandleToggleInput(uintptr_t screen, intptr_t pkgOff, intptr_t prefixOff,
                              int slot, uint32_t msg, const char* label,
                              std::atomic<bool>& setting, const wchar_t* iniKey) {
    if (msg != game::MSG_OPT_RIGHT && msg != game::MSG_OPT_LEFT) return;

    const bool newVal = !setting.load();
    setting.store(newVal);
    SaveBoolSetting(iniKey, newVal);

    DrawOptionRow(screen, pkgOff, prefixOff, slot, label, newVal);

    const char* pkgName = *reinterpret_cast<const char* const*>(screen + pkgOff);
    const uint32_t soundId = (msg == game::MSG_OPT_RIGHT) ? game::SOUND_OPT_RIGHT : game::SOUND_OPT_LEFT;
    PlayMenuSound(pkgName, soundId);
}

static void __fastcall MainMenu_NitrousEnabled_Input(uintptr_t screen, int /*unusedEdx*/, uint32_t msg) {
    HandleToggleInput(screen, game::MM_OFF_PKG_NAME, game::MM_OFF_LABEL_PREFIX,
                      3, msg, "MW Nitrous:", g_modEnabled, L"Enabled");
}

static void __fastcall MainMenu_FastRefill_Input(uintptr_t screen, int /*unusedEdx*/, uint32_t msg) {
    HandleToggleInput(screen, game::MM_OFF_PKG_NAME, game::MM_OFF_LABEL_PREFIX,
                      4, msg, "Fast Refill:", g_fastRefill, L"FastRefill");
}

static void __fastcall PauseMenu_NitrousEnabled_Input(uintptr_t screen, int /*unusedEdx*/, uint32_t msg) {
    HandleToggleInput(screen, game::PM_OFF_PKG_NAME, game::PM_OFF_LABEL_PREFIX,
                      g_pauseNitrousSlot, msg, "MW Nitrous:", g_modEnabled, L"Enabled");
}

static void __fastcall PauseMenu_FastRefill_Input(uintptr_t screen, int /*unusedEdx*/, uint32_t msg) {
    HandleToggleInput(screen, game::PM_OFF_PKG_NAME, game::PM_OFF_LABEL_PREFIX,
                      g_pauseFastRefillSlot, msg, "Fast Refill:", g_fastRefill, L"FastRefill");
}

// Replaces call 0x4D0030 at RVA 0x0D2F4B inside Main Menu Car Options builder.
static void __fastcall MainMenuCarOptionsHook(uintptr_t screen) {
    using DrawStabilityFn = void(__thiscall*)(uintptr_t);
    auto origDrawStability = reinterpret_cast<DrawStabilityFn>(g_gameBase + game::FN_MM_DRAW_STABILITY);
    origDrawStability(screen);

    auto callbacks = reinterpret_cast<void**>(screen + game::MM_OFF_CALLBACKS);
    callbacks[2] = reinterpret_cast<void*>(&MainMenu_NitrousEnabled_Input); // slot 3 (+0x48)
    callbacks[3] = reinterpret_cast<void*>(&MainMenu_FastRefill_Input);     // slot 4 (+0x4C)

    DrawOptionRow(screen, game::MM_OFF_PKG_NAME, game::MM_OFF_LABEL_PREFIX,
                  3, "MW Nitrous:", g_modEnabled.load());
    DrawOptionRow(screen, game::MM_OFF_PKG_NAME, game::MM_OFF_LABEL_PREFIX,
                  4, "Fast Refill:", g_fastRefill.load());
}

static void __stdcall SetupPauseMenuCarOptions(uintptr_t screen) {
    const bool altBranch =
        (*reinterpret_cast<const uint8_t*>(g_gameBase + game::PM_ALT_FLAG_1) != 0) ||
        (*reinterpret_cast<const uint32_t*>(g_gameBase + game::PM_ALT_FLAG_2) != 0);

    g_pauseNitrousSlot = altBranch ? 2 : 3;
    g_pauseFastRefillSlot = g_pauseNitrousSlot + 1;

    PauseShowSlot(screen, g_pauseNitrousSlot, 1);
    PauseShowSlot(screen, g_pauseFastRefillSlot, 1);
    PauseShowArrows(screen, g_pauseNitrousSlot);
    PauseShowArrows(screen, g_pauseFastRefillSlot);

    auto callbacks = reinterpret_cast<void**>(screen + game::PM_OFF_CALLBACKS);
    callbacks[g_pauseNitrousSlot - 1] = reinterpret_cast<void*>(&PauseMenu_NitrousEnabled_Input);
    callbacks[g_pauseFastRefillSlot - 1] = reinterpret_cast<void*>(&PauseMenu_FastRefill_Input);

    DrawOptionRow(screen, game::PM_OFF_PKG_NAME, game::PM_OFF_LABEL_PREFIX,
                  g_pauseNitrousSlot, "MW Nitrous:", g_modEnabled.load());
    DrawOptionRow(screen, game::PM_OFF_PKG_NAME, game::PM_OFF_LABEL_PREFIX,
                  g_pauseFastRefillSlot, "Fast Refill:", g_fastRefill.load());
}

static uintptr_t g_origPauseCarBuilder = 0;

// Replaces call 0x4C1DC0 at RVA 0x0C133B (esi = Pause Options screen ptr).
static __declspec(naked) void PauseMenuCarOptionsHookStub() {
    __asm {
        call dword ptr [g_origPauseCarBuilder]
        push esi
        call SetupPauseMenuCarOptions
        ret
    }
}

static bool WriteBytes(uintptr_t addr, const void* bytes, size_t len) {
    DWORD oldProtect = 0;
    if (!VirtualProtect(reinterpret_cast<void*>(addr), len, PAGE_EXECUTE_READWRITE, &oldProtect)) {
        return false;
    }
    std::memcpy(reinterpret_cast<void*>(addr), bytes, len);
    VirtualProtect(reinterpret_cast<void*>(addr), len, oldProtect, &oldProtect);
    FlushInstructionCache(GetCurrentProcess(), reinterpret_cast<void*>(addr), len);
    return true;
}

static bool PatchRelCall(uintptr_t callSite, const void* target) {
    uint8_t patch[5];
    patch[0] = 0xE8;
    const int32_t rel = static_cast<int32_t>(reinterpret_cast<uintptr_t>(target) - (callSite + 5));
    std::memcpy(patch + 1, &rel, sizeof(rel));
    return WriteBytes(callSite, patch, sizeof(patch));
}

static bool MatchesBytes(uintptr_t addr, const uint8_t* expected, size_t len) {
    return game::Readable(reinterpret_cast<const void*>(addr), len) &&
           std::memcmp(reinterpret_cast<const void*>(addr), expected, len) == 0;
}

static void InstallMenuHooks(uintptr_t base) {
    g_gameBase = base;
    g_origPauseCarBuilder = base + game::FN_PM_CAR_BUILDER;

    // Main Menu -> Options -> Car Options
    const uint8_t expectedCmp2[3]        = { 0x83, 0xF8, 0x02 };
    const uint8_t expectedMmTailCall[5]  = { 0xE8, 0xE0, 0xD0, 0xFF, 0xFF };
    const uint8_t patchedCmp4[3]         = { 0x83, 0xF8, 0x04 };

    const uintptr_t mmLoop1 = base + game::MM_CAR_LOOP1_CMP;
    const uintptr_t mmLoop2 = base + game::MM_CAR_LOOP2_CMP;
    const uintptr_t mmTail  = base + game::MM_CAR_TAIL_CALL;

    if (MatchesBytes(mmLoop1, expectedCmp2, sizeof(expectedCmp2)) &&
        MatchesBytes(mmLoop2, expectedCmp2, sizeof(expectedCmp2)) &&
        MatchesBytes(mmTail, expectedMmTailCall, sizeof(expectedMmTailCall))) {
        WriteBytes(mmLoop1, patchedCmp4, sizeof(patchedCmp4));
        WriteBytes(mmLoop2, patchedCmp4, sizeof(patchedCmp4));
        PatchRelCall(mmTail, reinterpret_cast<const void*>(&MainMenuCarOptionsHook));
    }

    // Pause Menu (mid-race) -> Options -> Car Options
    const uint8_t expectedPmCall[5] = { 0xE8, 0x80, 0x0A, 0x00, 0x00 };
    const uintptr_t pmCall = base + game::PM_CAR_CALL;
    if (MatchesBytes(pmCall, expectedPmCall, sizeof(expectedPmCall))) {
        PatchRelCall(pmCall, reinterpret_cast<const void*>(&PauseMenuCarOptionsHookStub));
    }
}

static void NitrousUpdaterThread(uintptr_t gameBase) {
    const int updateIntervalMs = 25;
    // The game freezes for roughly half a second right after unpausing.
    // Refilling during that freeze shows up as an instant nitrous jump,
    // so hold the refill for 1s total after unpausing.
    const DWORD unpauseBufferMs = 1000;

    int lastNitroValue = -1;
    ULONGLONG lastDecreaseTime = 0;

    ULONGLONG lastUpdateTime = GetTickCount64();
    ULONGLONG gameTime = 0;
    bool wasGamePaused = false;
    ULONGLONG unpauseTime = 0;

    while (true) {
        ULONGLONG now = GetTickCount64();
        ULONGLONG elapsedTime = now - lastUpdateTime;

        if (elapsedTime < updateIntervalMs) {
            Sleep(static_cast<DWORD>(updateIntervalMs - elapsedTime));
            continue;
        }

        bool isGamePaused = game::IsGamePaused(gameBase);

        if (wasGamePaused && !isGamePaused) {
            unpauseTime = now;
        }

        if (!isGamePaused) {
            if (!wasGamePaused) {
                gameTime += elapsedTime;
            }
        }

        lastUpdateTime = now;
        wasGamePaused = isGamePaused;

        if (isGamePaused) {
            Sleep(updateIntervalMs);
            continue;
        }

        if (!g_modEnabled.load()) {
            lastNitroValue = -1;
            lastDecreaseTime = gameTime;
            Sleep(updateIntervalMs);
            continue;
        }

        if ((now - unpauseTime) < unpauseBufferMs) {
            Sleep(updateIntervalMs);
            continue;
        }

        uintptr_t ent = game::FindPlayerEntity(gameBase);
        if (ent == 0) {
            lastNitroValue = -1;
            Sleep(updateIntervalMs);
            continue;
        }

        const int maxNitro = *reinterpret_cast<int*>(ent + game::ENT_NITRO_MAX);
        if (maxNitro <= 0 || maxNitro == game::NITRO_NO_SENTINEL) {
            // No nitrous equipped on this car.
            lastNitroValue = -1;
            Sleep(updateIntervalMs);
            continue;
        }

        const uintptr_t nitroAddr = ent + game::ENT_NITRO_CURRENT;
        int currentValue = *reinterpret_cast<int*>(nitroAddr);
        if (currentValue < 0 || currentValue > maxNitro) {
            lastNitroValue = -1;
            Sleep(updateIntervalMs);
            continue;
        }

        // The game drains this field while boosting; treat any drop (or an
        // active boost, flagged by the game at +0x3FC) as nitrous usage and
        // restart the refill cooldown.
        const bool boosting = *reinterpret_cast<int*>(ent + game::ENT_NITRO_BOOSTED) != 0;
        if (boosting || (lastNitroValue >= 0 && currentValue < lastNitroValue)) {
            lastDecreaseTime = gameTime;
        }
        lastNitroValue = currentValue;

        const bool fastRefill = g_fastRefill.load();
        const DWORD cooldownMs = fastRefill ? 1000 : 2000;

        // Speed converted to mph. The tuning thresholds below (50-100) were
        // authored for mph, so always use the mph scale regardless of what
        // the HUD displays (the game's km/h option only affects the readout).
        const float speedMs = *reinterpret_cast<float*>(ent + game::ENT_SPEED_MS);
        const int carSpeed = static_cast<int>(speedMs * 2.237f);

        int minSpeed = fastRefill ? 20 : 50;
        int maxSpeed = fastRefill ? 140 : 100;
        double minTime = fastRefill ? 35.0 : 50.0;
        double maxTime = fastRefill ? 15.0 : 30.0;

        if (carSpeed < minSpeed) {
            Sleep(updateIntervalMs);
            continue;
        }

        int clampedSpeed = std::max(minSpeed, std::min(carSpeed, maxSpeed));
        double t = (clampedSpeed - minSpeed) / static_cast<double>(maxSpeed - minSpeed);
        double refillTime = minTime + t * (maxTime - minTime);

        // Scale by the real elapsed time so a full bar takes refillTime
        // seconds regardless of how often the update loop actually runs
        // (Sleep granularity makes it ~32 Hz instead of a nominal 40 Hz).
        double dtSec = elapsedTime / 1000.0;
        if (dtSec > 0.25) dtSec = 0.25;  // ignore huge gaps (loading, stalls)
        int refillIncrement = static_cast<int>(maxNitro * dtSec / refillTime);
        if (refillIncrement < 1) refillIncrement = 1;

        if ((gameTime - lastDecreaseTime) >= cooldownMs && currentValue < maxNitro) {
            *reinterpret_cast<int*>(nitroAddr) = std::min(currentValue + refillIncrement, maxNitro);
        }

        Sleep(updateIntervalMs);
    }
}

static DWORD WINAPI MainThread(HMODULE hModule) {
    wchar_t iniPath[MAX_PATH];
    GetModuleFileNameW(hModule, iniPath, MAX_PATH);
    wchar_t* lastSlash = wcsrchr(iniPath, L'\\');
    if (lastSlash != nullptr) {
        *lastSlash = 0;
    }
    wcscat_s(iniPath, L"\\NFSUMostWantedNitrousSystem.ini");
    g_iniPath = iniPath;

    LoadConfig(g_iniPath);

    HMODULE hGame = GetModuleHandleW(L"Speed.exe");
    if (hGame == nullptr) {
        // Ultimate ASI Loader may run us before Speed.exe is mapped under that name.
        hGame = GetModuleHandleW(nullptr);
    }
    uintptr_t gameBase = reinterpret_cast<uintptr_t>(hGame);
    if (gameBase == 0) return 0;

    InstallMenuHooks(gameBase);

    std::thread updater(NitrousUpdaterThread, gameBase);
    updater.detach();
    return 0;
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD ul_reason_for_call, LPVOID lpReserved) {
    if (ul_reason_for_call == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hModule);
        CreateThread(nullptr, 0, (LPTHREAD_START_ROUTINE)MainThread, hModule, 0, nullptr);
    }
    return TRUE;
}
