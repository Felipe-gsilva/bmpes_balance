# BMPES Global Rebalancer

Pipeline agnóstico à versão do BMPES (16.1, 16.2+) para normalização Gaussiana global de OVRs, saneamento estrito de idades congeladas, limpeza de *PlayerSkills* e preenchimento/ajuste de Valor de Mercado via *Surrogate Model* em `EDIT00000000` e `Player.bin`.

## Como rodar ao atualizar o BMPES (ex.: 16.2, 16.3)

1. Instale a nova versão do BMPES normalmente e abra/feche o jogo uma vez se precisar gerar o `EDIT00000000` atualizado.
2. Rode os testes unitários:
   ```powershell
   python -m unittest discover -v
   ```
3. Rode primeiro em modo simulação (`--dry-run`, não altera nenhum arquivo):
   ```powershell
   python bmpes_balance.py --dry-run
   ```
4. Se os números por liga estiverem coerentes, aplique (cria backups `.bak` com data/hora automaticamente):
   ```powershell
   python bmpes_balance.py --apply
   ```

## Arquitetura do pipeline
- **Normalização Gaussiana Global (`z-score` por liga/tier em `config.json`)**: lê `CompetitionEntry.bin` por prioridade de competição doméstica, preserva as Top 5 ligas europeias como âncora e projeta cada liga/tier para `gaussian_targets` (+ `tier_max_ovr` opcional para residuais), aplicando `physical_drop_scale: 0.50` e `gk_soft_drop_tiers` apenas em divisões inferiores (`BR_B`, `ARG`, `BR_C`, `BR_D`, `OSA`, etc. — mantendo Série A e Europa intactas nos goleiros).
- **Idades congeladas (`ref_2020_ages.json`)**: exige correspondência estrita de nome + sobrenome (`extract_name` no offset `+54` + `names_match`) e `age >= 22` antes de atualizar idades paradas de 2020 para `target_year`.
- **Surrogate Model de Valor de Mercado (`Player.bin`)**: regressão log-linear robusta (Huber IRLS) treinada em tempo de execução direto nos valores limpos do Transfermarkt da própria base pós-Gaussiana (`OVR × Idade × Posição × Liga`), preenchendo zeros/valores quebrados abaixo do piso e contendo exageros apenas fora do Top 5 Europa quando houve queda real de OVR.
- **Táticas Klashman 26/27 (`klashman_tactics.py`)**: injeta apenas os 3 presets táticos fluidos (`[4:484]`) e flags de suporte (`[534:540]`) para times casados por ID+nome verificado, alias/nome único ou arquétipos táticos explícitos em `tactics_archetypes` no `config.json` (usado para dar variedade tática e Formação Fluída aos 20 clubes do Brasileirão Série A sem sobrescrever matches exatos/remapeados), reordenando o XI titular do BMPES por custo posicional mínimo para encaixar na nova formação enquanto preserva titulares, reservas, capitães, batedores e atributos intactos.
- **Sider & `PES21_Hook` Sync (`sider_sync.py`)**: sincroniza de forma idempotente no `sider.ini` do jogo todas as raízes `cpk.root` (New Player Model V1.1 `Add-On`, `LEG UV`, `Los Cats - MOD Cabelos`, `PITCH SOUND`, `Ultimate_ATM` e `F4L_REALISTIC_GAMEPLAY` — F4L Realistic Gameplay V5.1 via `livecpk`, antes de `BMPES\Servidor de Jogabilidade`, preservando `Data\dt18_all.cpk`, `Data\dt13_all.cpk` e `PES2021.exe`), módulos Lua (`Dynamic_Difficulty.lua`, `Evolve_GK_Mod_V1.lua` + `Evolve_GK_Mod_V1.ini` com 6/6 hooks RVAs verificados no `PES2021.exe` CPY 1.1.0, `referee_strictness.lua`, `handball.lua`, `RealAddedTime.lua`, `KickoffToss.lua` com patch de 1 linha aceitando `SizeOfImage = 0x1b97c000`, `noregens.lua` com swap verificado da vtable `EventReincarnationListener` em `0x27fed70` para CPY 1.01.00 + fallback Steam 1.07.01, `MatchFocus.lua` + `MatchFocus.ini` (v3.1 com `bodycam_dx.dll` e `matchfocus_card.dll`), `ExPlayerBoo.lua` (v1.3 com patch de 1 linha aceitando `SizeOfImage = 0x1B97C000` + lista Brasileirão Série A no `boo_list.ini`), `GFX_lod.lua`, `reactive_nets_physics.lua`, `WeatherConditions.lua`, `kitglobal.lua`, `BALFullControl_blue41.lua`), desativa raízes antigas/conflitantes (`New Model_Global`, `Global Model Final`, `real turf` e `.\livecpk\FL27Dribbling` via `disable_cpk_roots`) e módulos Lua conflitantes/antigos (`AI_Tweaks.lua`, `cloth-fx.lua`, `FL27Dribbling.lua`, `FL27AITakeOns.lua` e `OptimizedRealism\OptimizedRealism.lua` via `disable_lua_modules`), mantendo os menus nativos do BMPES ativos (`.\BMPES\Servidor de Menus`, `MOD_MENU_SEM_LOBBIES.lua` e `MenuServer.lua`), e espelha o `EDIT00000000` atualizado para `PES21_Hook\EDIT00000000` (quando o hash muda, criando backup `.bak`).
- **Segurança & Overrides**: trava de idempotência por SHA-256 (`applied_manifest.json`, contornável com `--force`), escrita atômica, backups `.bak` e ajustes pontuais em `overrides.json` (ex.: Hugo Souza `121259` com `S33`).

## Replicar mods externos (`D:\Pes2021\_mods_staging`)
Os arquivos dos mods externos ficam guardados em `D:\Pes2021\_mods_staging` (`01_gfx_lod` até `12_ex_player_boo_v1.3`). Em uma reinstalação limpa de uma nova versão do BMPES:
1. Copie `F4L_REALISTIC_GAMEPLAY` (de `06_f4l_rgp_v5.1\F4L_RGP_V5.1\SIDER_VERSION\livecpk\`) para `livecpk\F4L_REALISTIC_GAMEPLAY` na pasta do jogo (não substitua `Data\dt18_all.cpk`, `Data\dt13_all.cpk` nem `PES2021.exe`).
2. Copie `Evolve_GK_Mod_V1.lua` e `Evolve_GK_Mod_V1.ini` (de `07_evolve_gk_mod_v1\`) para `modules\` na pasta do jogo.
3. Copie o conteúdo de `08_fl27_gameplay_immersion\` (`modules\`, `content\fl27-dribbling\` e `livecpk\FL27Dribbling\`) para a pasta do jogo:
   - Inclui `referee_strictness.lua`/`.ini`, `RealAddedTime.lua`, `handball.lua`, `KickoffToss.lua` (com patch de 1 linha na linha 171 aceitando `SizeOfImage == 0x1b97c000` do `PES2021.exe` CPY 1.1.0; 21/21 âncoras de bytes verificadas).
   - **Desativados por padrão (`disable_cpk_roots` / `disable_lua_modules`):** `.\livecpk\FL27Dribbling`, `FL27Dribbling.lua` e `FL27AITakeOns.lua` (mantidos em staging para testes isolados, mas desligados porque empilhar com `F4L 5.1` deixa a condução dura e joga a bola longe do corpo).
   - **Excluídos de propósito:** `NoCatchUp.lua` (escreve 5 NOPs em `0x142E8B4A0`, que cai em `.rdata` no `PES2021.exe` CPY 1.1.0 e pode causar crash), `ExPlayerBoo` antigo do RAR (o script principal `ExPlayerBoo.lua` não veio no RAR — substituído pela v1.3 completa em `12_ex_player_boo_v1.3`) e `MatchMinutesMenu.lua`. Também não copiamos `Handball-FL27-menu` para não alterar `matchMenuSettingList.bin` do BMPES.
4. **`09_optimized_realism_3.5.4` (DESATIVADO por padrão — mantido apenas em staging):**
   - Removido da pasta `modules\` do jogo e desativado via `disable_lua_modules` (`OptimizedRealism\OptimizedRealism.lua`) porque o painter de tabelas/classificação conflita com os módulos customizados de tabela/calendário do BMPES (`MenuModeCmnStandingsMenu@menu`, `the parts of the page can not be read`), causando travamento na Master Liga antes de abrir o calendário.
   - Os menus nativos do BMPES (`.\BMPES\Servidor de Menus`, `MOD_MENU_SEM_LOBBIES.lua` e `MenuServer.lua`) permanecem ativos.
5. Copie `10_no_regens\modules\noregens.lua` para `modules\noregens.lua` na pasta do jogo (pesquisa original Durandil67 & juce; padrão CPY 1.01.00 verificado na vtable `EventReincarnationListener` em `0x27fed70`, único no binário, com fallback Steam 1.07.01; **nota:** se quiser trocar de clube na virada de temporada da Master Liga, comente temporariamente `noregens.lua` no `sider.ini`, faça a troca e reative depois).
6. Copie `11_matchfocus_v3.1\modules\` e `11_matchfocus_v3.1\content\` para a pasta do jogo (inclui `MatchFocus.lua`, `MatchFocus.ini`, `content\bodycam\bodycam_dx.dll` e `content\matchfocus\`; não sobrescreva `lib\nesalib.lua` nem `BroadCastCam.lua`).
7. Copie `12_ex_player_boo_v1.3\modules\` para `modules\` na pasta do jogo (v1.3 com patch de 1 linha aceitando `SizeOfImage == 0x1B97C000` do `PES2021.exe` CPY 1.01.00 + lista personalizada de ex-jogadores do Brasileirão Série A em `boo_list.ini`, preservando `boo_list.default.ini`).
8. Restaure os demais mods de `01_gfx_lod` até `05_pitch_audio` (e os demais `livecpk`/módulos usados).
9. Rode `python sider_sync.py --apply` (ou `python bmpes_balance.py --apply`) para reaplicar automaticamente todas as entradas, âncoras e desativações no `sider.ini`.

## Sider isolado (`sider_sync.py`)
Para checar ou reaplicar apenas as entradas customizadas no `sider.ini` após uma atualização do BMPES:
```powershell
python sider_sync.py --dry-run
python sider_sync.py --apply
```

## Táticas isoladas (`klashman_tactics.py`)
Para reimportar apenas as táticas (sem mexer em OVRs/idades/`Player.bin`) em um `EDIT00000000` já balanceado:
```powershell
python klashman_tactics.py --dry-run
python klashman_tactics.py --apply
```

## Opções úteis
- `--no-age-fix`: pula o ajuste de idades congeladas.
- `--no-overrides`: pula o `overrides.json`.
- `--no-tactics`: pula a injeção de táticas Klashman no `bmpes_balance.py`.
- `--tactics-dir <pasta>`: aponta para uma pasta alternativa com arquivos `*.PES2021_tactics`.
- `--no-sider-sync`: pula a sincronização de `sider.ini` e `PES21_Hook\EDIT00000000`.
- `--game-dir <pasta>`: aponta para uma pasta alternativa de instalação do jogo com `sider.ini`.
- `--force`: permite `--apply` mesmo quando os arquivos coincidem com um hash em `applied_manifest.json`.
- `--edit <caminho>` / `--pesdb <pasta>`: aponta para caminhos alternativos.
