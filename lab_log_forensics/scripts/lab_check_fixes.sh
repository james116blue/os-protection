#!/bin/bash
#
# lab_check_fixes.sh — проверка устранения уязвимостей в учебном кейсе.
#
# Студент собирает «исправленную» копию конфигурации:
#     cp -a /opt/lab_case/etc /root/hardening/
#     cp -a /opt/lab_case/var/spool/cron/crontabs/www-data /root/hardening/crontab-www-data
#     cp -a /opt/lab_case/root/.ssh/authorized_keys /root/hardening/authorized_keys
# правит файлы и запускает этот скрипт:
#     sudo ./lab_check_fixes.sh /root/hardening
#
# Скрипт НИЧЕГО не меняет — только читает и оценивает.
# Код выхода: 0 — всё закрыто, 1 — остались открытые пункты.

set -uo pipefail

DIR="${1:-/root/hardening}"
PASS=0
FAIL=0
NOTES=()

if [ ! -d "$DIR" ]; then
    echo "Нет каталога $DIR. Сначала: cp -a /opt/lab_case/etc $DIR" >&2
    exit 1
fi

ok()   { PASS=$((PASS+1)); printf '  [ OK ] %s\n' "$1"; }
bad()  { FAIL=$((FAIL+1)); NOTES+=("$1"); printf '  [ !  ] %s\n' "$1"; }
skip() { printf '  [ -- ] %s\n' "$1"; }

echo "Проверяю: $DIR"
echo

echo "1. SSH: вход по паролю и root"
SSH="$DIR/etc/ssh/sshd_config"
if [ -f "$SSH" ]; then
    if grep -Eq '^[[:space:]]*PermitRootLogin[[:space:]]+no' "$SSH"; then
        ok "PermitRootLogin выключен"
    else
        bad "В sshd_config остался вход root (нужно PermitRootLogin no)"
    fi
    if grep -Eq '^[[:space:]]*PasswordAuthentication[[:space:]]+no' "$SSH"; then
        ok "PasswordAuthentication выключен"
    else
        bad "В sshd_config остался вход по паролю (нужно PasswordAuthentication no)"
    fi
    tries=$(grep -Eo '^[[:space:]]*MaxAuthTries[[:space:]]+[0-9]+' "$SSH" | awk '{print $2}' | tail -1)
    if [ -n "${tries:-}" ] && [ "$tries" -le 3 ]; then
        ok "MaxAuthTries = $tries (<= 3)"
    else
        bad "MaxAuthTries не ограничен (сейчас: ${tries:-не задан}; нужно 3)"
    fi
else
    skip "нет $SSH"
fi
echo

echo "2. sudo: беспарольный запуск от root"
SUDO="$DIR/etc/sudoers.d/deploy"
if [ -f "$SUDO" ]; then
    # Ищем именно активные (не закомментированные) строки с NOPASSWD.
    if grep -Ev '^[[:space:]]*(#|$)' "$SUDO" | grep -q 'NOPASSWD'; then
        if grep -Ev '^[[:space:]]*(#|$)' "$SUDO" | grep -Eq 'NOPASSWD:[[:space:]]*ALL[[:space:]]*$'; then
            bad "В $SUDO осталось NOPASSWD: ALL — это полный root без пароля"
        else
            bad "В $SUDO остался беспарольный sudo (NOPASSWD) — уберите его совсем"
        fi
    else
        ok "беспарольный sudo убран"
    fi
    if grep -Ev '^[[:space:]]*(#|$)' "$SUDO" | grep -Eq '/usr/bin/(tee|crontab|curl|tar)'; then
        bad "через sudo всё ещё разрешены tee/crontab/curl/tar — это обход"
    fi
else
    ok "файла $SUDO нет — правило удалено"
fi
echo

echo "3. Захваченные ключи SSH"
AK="$DIR/authorized_keys"
[ -f "$AK" ] || AK="$DIR/root/.ssh/authorized_keys"
if [ -f "$AK" ]; then
    n=$(grep -cE '^ssh-' "$AK" 2>/dev/null || echo 0)
    if [ "$n" -le 1 ]; then
        ok "лишний ключ удалён (осталось ключей: $n)"
    else
        bad "в authorized_keys остались чужие ключи (сейчас: $n, должен быть только ops@bastion)"
    fi
    if grep -q 'kali@' "$AK"; then
        bad "в authorized_keys остался ключ атакующего"
    fi
else
    skip "нет authorized_keys"
fi
echo

echo "4. Задача в cron пользователя www-data"
CR="$DIR/crontab-www-data"
[ -f "$CR" ] || CR="$DIR/var/spool/cron/crontabs/www-data"
if [ -f "$CR" ]; then
    if grep -q '/tmp/\.cache' "$CR"; then
        bad "в crontab www-data остался запуск /tmp/.cache/…"
    else
        ok "подозрительная задача из cron удалена"
    fi
else
    ok "файла cron нет — задача удалена целиком"
fi
echo

echo "5. Межсетевой экран"
UFW="$DIR/etc/ufw/ufw.conf"
if [ -f "$UFW" ]; then
    if grep -Eq '^[[:space:]]*ENABLED=yes' "$UFW"; then
        ok "ufw включён"
    else
        bad "ufw всё ещё выключен (ENABLED=no)"
    fi
else
    skip "нет $UFW"
fi
echo

echo "6. Веб-сервер: эксплуатация CVE-2021-41773"
HTTPD="$DIR/usr/local/apache2/conf/httpd.conf"
[ -f "$HTTPD" ] || HTTPD="$DIR/etc/apache2/apache2.conf"
if [ -f "$HTTPD" ]; then
    # Причина уязвимости: Require all granted для всего корня ФС
    if awk '/<Directory *\/>/,/<\/Directory>/' "$HTTPD" | grep -q 'Require all granted'; then
        bad "в $HTTPD у <Directory /> стоит Require all granted — обход каталога работает"
    else
        ok "доступ ко всему корню ФС закрыт (Require all denied)"
    fi
    # Второй фактор: включённый CGI на /cgi-bin
    if grep -Eq '^[[:space:]]*LoadModule[[:space:]]+cgid_module' "$HTTPD"; then
        bad "модуль mod_cgid загружен — через обход можно выполнять команды"
    else
        ok "mod_cgid отключён"
    fi
    if awk '/<Directory ".*cgi-bin">/,/<\/Directory>/' "$HTTPD" | grep -q 'ExecCGI'; then
        bad "в каталоге cgi-bin включён ExecCGI — уберите или закройте каталог"
    fi
else
    ok "конфигурация Apache удалена"
fi
echo

echo "7. Файл закрепления"
PERSIST=$(find "$DIR" -name '.*.sh' -path '*cache*' -o -name '.*.sh' 2>/dev/null | head -1)
if [ -n "${PERSIST:-}" ]; then
    bad "файл закрепления всё ещё на месте: $PERSIST"
else
    ok "файлов закрепления в копии не осталось"
fi
echo

echo "8. Правило аудита (свой контроль)"
RULE=$(find "$DIR" -path '*audit*' -name '*.rules' 2>/dev/null | head -1)
if [ -n "${RULE:-}" ]; then
    if grep -qE '\-w /etc/shadow|-w /etc/sudoers|-w /root/.ssh' "$RULE"; then
        ok "правило аудита для чувствительных файлов добавлено ($RULE)"
    else
        bad "файл $RULE есть, но в нём нет наблюдения за /etc/shadow, sudoers или ключами"
    fi
else
    bad "нет правил аудита: добавьте файл вида hardening/audit/lab.rules"
fi
echo

TOTAL=$((PASS+FAIL))
echo "-----------------------------------------------"
printf 'Закрыто: %d из %d\n' "$PASS" "$TOTAL"

ID="$(cat /opt/lab_case/case.json 2>/dev/null | python3 -c 'import json,sys;print(json.load(sys.stdin)["student_id"])' 2>/dev/null || echo unknown)"
FP="$(printf '%s|%s|%s' "$ID" "$PASS" "${NOTES[*]:-clean}" | sha256sum | cut -c1-16)"
echo "Отпечаток проверки: FIX:$FP"
echo "Скриншот с этой строкой подтверждает, что проверка выполнена в вашем кейсе."
echo "-----------------------------------------------"

if [ "$FAIL" -eq 0 ]; then
    echo "Готово: все пункты закрыты."
    exit 0
fi
echo "Остались открытые пункты — см. пометки [ ! ] выше."
exit 1
