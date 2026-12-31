# NFSU Most Wanted Nitrous System

A mod for Need for Speed: Underground (2003) that replaces the nitrous system with the nitrous system from Need for Speed: Most Wanted (2005).

## What it does

In the vanilla game, nitrous does not refill during a race: once the bar is empty, it stays empty. This mod changes the nitrous to work the way it does in Most Wanted: after you use it and wait for a short cooldown, the bar refills itself over time.

The refill rate is not constant. It depends on your speed:

- At higher speeds the bar refills faster. At low speeds the refill is slower.
- The refill starts only after a cooldown that begins when you use the nitrous.
- The refill does not advance while the game is paused.

## Options

You can change the mod's settings directly in-game under **Options -> Car Options** (available from both the main menu and the pause menu mid-race). Changes take effect immediately and are saved automatically to `NFSUMostWantedNitrousSystem.ini` next to the mod.

The settings are:

- `Enabled` (`MW Nitrous`) - enables or disables the Most Wanted nitrous refill system. (0 = Off, 1 = On)
- `FastRefill` (`Fast Refill`) - makes the refill faster: it starts working at lower speeds, stops scaling at higher speeds, and the cooldown after using the nitrous is shorter. (0 = Off, 1 = On)

You can also edit `NFSUMostWantedNitrousSystem.ini` manually before launching the game.

## How it works technically

The mod reads the game's own nitrous values (current amount, capacity, and boost state) directly from the car structures inside Speed.exe, found by reverse engineering the game, so it does not depend on memory pointer chains that can break. Speed is read from the same value the speedometer displays, in the same units (mph or km/h) you have set in the game options. It also hooks the main menu and pause menu Car Options builders to add native toggle rows that sync with the INI file.
