# WF-01 source snapshot

Reference source of the WF-01 workflow controller as it runs in a private development environment. This is not an installable release: paths, accounts and the project identifier are those of one self-hosted deployment.

[Русская версия](#русская-версия)

## Layout

| Path | What it is |
|---|---|
| `controller/wf01/` | Workflow controller: GitHub intake (`bridge.py`), signed owner policies (`policy.py`), task state and outbox (`core.py`), executor adapters and isolation (`adapters.py`, `appserver.py`, `execjsonl.py`), lab exchange protocol `sz-lab-v1` (`labx.py`), Telegram notifications |
| `controller/systemd/`, `controller/deploy/` | systemd units, sysusers/tmpfiles rules, egress allow-lists, polkit rule, Claude client sandbox settings |
| `controller/config/` | Example configuration, policy template, model catalog, synthetic test profile |
| `controller/tests/` | Offline regression tests (Python `unittest`, stdlib only) |
| `lab-runner/` | Lab runner: runs one Claude request per start in a rootless Docker container behind an egress proxy that allows only the Anthropic API |
| `transport/` | Kanban board transport helper |
| `docs/SZ-LAB-V1-PROTOCOL.md` | Lab task exchange protocol: GitHub Issue → controller → runner → results back to the Issue |

## Provenance

Snapshot of the lab release R2-ops (release manifest `a9f3a43e8be2ade1ce87e8f4882518138918448f0bae0d969cc726120ec43ac2`): R2 with Telegram notifications for lab requests. The following were removed before publication:

- `MANIFEST.json` and `config/product-slice.json`, which describe a private product repository;
- the bundled third-party transport archive (`deploy/p0/transport.tar.gz`);
- internal installation notes, acceptance reports and test logs.

The home path and the operator account name were replaced with `/home/operator` and `operator`; the project identifier and the GitHub repository with the placeholders `example` and `example-org/example-repo`. No credentials, tokens, keys, chat IDs or logs are included. Test fixtures contain only obviously fake values.

## Tests

```bash
cd controller
python3 -IB -c 'import sys,unittest; sys.path[:0]=[".","tests"]; unittest.main(module=None,argv=["x","discover","-s","tests","-t","tests"])'
```

Most tests are offline. Expected failures outside the original environment:

- tests that check the release manifest or the private product slice (`test_finish`, `test_p0_window`, `test_release_baseline`, `test_release_integration`), because these files were removed;
- tests that start the pinned Codex or Claude clients installed on the host (`test_codex_home`, `test_rpc_compat`, `test_exec*`, `test_handoff`, `test_no_shell_one`, `test_reserve_gitonly`, `test_capture_denied`). `test_codex_home` and `test_rpc_compat` can hang without them.

## Status and license

Experimental. Not reviewed for use outside its original environment. No license has been granted yet: the code is published for reading and discussion only.

---

## Русская версия

Снимок исходников контроллера WF-01 из частной среды разработки. Это не устанавливаемый выпуск: пути, учётные записи и идентификатор проекта относятся к одной конкретной установке.

**Происхождение.** Лабораторный выпуск R2-ops (манифест `a9f3a43e…`): R2 плюс уведомления Telegram о лабораторных заданиях. Перед публикацией удалено:

- `MANIFEST.json` и `config/product-slice.json` (описывают закрытый репозиторий продукта);
- сторонний архив транспорта;
- внутренние инструкции, отчёты приёмок и журналы тестов.

Домашний путь и имя учётной записи заменены на `/home/operator` и `operator`, идентификатор проекта и репозиторий GitHub — на заглушки `example` и `example-org/example-repo`. Учётных данных, токенов, ключей, идентификаторов чатов и журналов нет. В тестах только заведомо фальшивые значения.

**Тесты.** Часть тестов вне исходной среды не проходит: им нужны удалённые файлы или установленные клиенты Codex и Claude (список выше).

**Лицензия** пока не выбрана: код опубликован только для ознакомления.
