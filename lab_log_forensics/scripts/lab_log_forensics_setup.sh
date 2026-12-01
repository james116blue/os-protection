#!/bin/bash
#
# lab_log_forensics_setup.sh
# Готовит учебный кейс для лабораторной «Журналирование и аудит».
#
# Использование:
#   sudo ./lab_log_forensics_setup.sh "Ivanov_I_I"
#   sudo ./lab_log_forensics_setup.sh "Ivanov_I_I" --dir /opt/lab_case
#
# Что делает:
#   1) выдаёт (или переиспользует) метку LAB_TOKEN и встраивает её в приглашение;
#   2) ставит auditd (нужны ausearch/aureport, чтобы читать audit.log);
#   3) генерирует уникальный кейс инцидента в /opt/lab_case;
#   4) печатает сводку: хост, окно инцидента, контрольные хэши.
#
# Скрипт НИЧЕГО не меняет в реальных журналах системы: кейс — это отдельное
# дерево /opt/lab_case/var/log, снятое «с пострадавшего сервера».

set -euo pipefail

if [ "$EUID" -ne 0 ]; then
    echo "Запустите с sudo/от root." >&2
    exit 1
fi

STUDENT_ID="${1:-}"
if [ -z "$STUDENT_ID" ]; then
    echo "Использование: sudo $0 \"Фамилия_И_О\" [--dir /opt/lab_case]" >&2
    exit 1
fi
shift

CASE_DIR="/opt/lab_case"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

while [ $# -gt 0 ]; do
    case "$1" in
        --dir) CASE_DIR="$2"; shift 2 ;;
        *) echo "Неизвестный аргумент: $1" >&2; exit 1 ;;
    esac
done

echo "=== [0] Метка лабораторной работы ==="
if [ -s /etc/lab-token ]; then
    LAB_TOKEN="$(cat /etc/lab-token)"
    echo "Используется существующая метка из /etc/lab-token."
else
    LAB_TOKEN="$(printf '%s|%s|%s|%s' "$STUDENT_ID" "$(hostname)" "$(date +%s)" \
                 "$(openssl rand -hex 4)" | sha256sum | cut -c1-16)"
    printf '%s\n' "$LAB_TOKEN" > /etc/lab-token
fi
chmod 644 /etc/lab-token

cat > /etc/profile.d/99-lab-token.sh <<EOF
# Метка лабораторной работы — в приглашении терминала
export LAB_TOKEN="$LAB_TOKEN"
if [ -n "\${PS1:-}" ]; then
    PS1="[LAB:\$LAB_TOKEN] \$PS1"
fi
EOF
chmod 644 /etc/profile.d/99-lab-token.sh

echo "LAB_TOKEN = $LAB_TOKEN"
echo "Откройте новый терминал (или выполните: exec bash -l), чтобы метка появилась."

echo "=== [1] Инструменты чтения журналов ==="
if ! command -v ausearch >/dev/null 2>&1; then
    apt-get update -qq || true
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq auditd >/dev/null || \
        echo "Не удалось поставить auditd автоматически — поставьте вручную: apt install auditd"
fi
for t in ausearch aureport journalctl; do
    command -v "$t" >/dev/null 2>&1 && echo "  ok: $t" || echo "  нет: $t"
done

echo "=== [2] Генерация кейса ==="
# Защита от опечатки в --dir: каталог должен быть достаточно глубоким.
case "$CASE_DIR" in
    /|/root|/home|/etc|/var|/usr|/opt|/srv|/tmp)
        echo "Отказ: --dir указывает на системный каталог ($CASE_DIR)." >&2
        exit 1 ;;
esac
rm -rf "$CASE_DIR"
mkdir -p "$CASE_DIR"

python3 "$HERE/gen_case.py" --student-id "$STUDENT_ID" --out "$CASE_DIR" \
    | tee "$CASE_DIR/case.json.tmp" >/dev/null
mv "$CASE_DIR/case.json.tmp" "$CASE_DIR/case.json"

# Права: читать может любой, писать — только root (журналы не должны «поплыть»).
chown -R root:root "$CASE_DIR"
chmod -R a+rX "$CASE_DIR"
chmod 750 "$CASE_DIR"
find "$CASE_DIR/var/log" -type f -exec chmod 640 {} \;
chmod 755 "$CASE_DIR/tmp/cache"/* 2>/dev/null || true

echo "=== [3] Что получилось ==="
python3 - "$CASE_DIR/case.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
print(f"  Студент:   {d['student_id']}")
print(f"  Хост:      {d['host']}")
print(f"  Аккаунт:   {d['admin_account']}")
print(f"  Окно:      {d['incident_window']}")
print(f"  Каталог:   кейс лежит в /opt/lab_case")
PY

echo
echo "Далее:"
echo "  cd /opt/lab_case && ls -R var/log"
echo "  cat opt/incident/ticket.md"
echo "  ausearch -if var/log/audit/audit.log -k lab_persist --interpret"
echo
echo "Проверка устранения уязвимостей:  sudo $HERE/lab_check_fixes.sh"
