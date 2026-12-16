#!/bin/bash
# Запуск: sudo bash setup.sh   (portal.py має лежати поруч)
set -e
[ "$EUID" -eq 0 ] || { echo "Запусти: sudo bash setup.sh"; exit 1; }
U=${SUDO_USER:-user}

read -rsp "Пароль для панелі та веб-терміналу (без лапок і символу \$): " PW; echo

apt-get update
apt-get install -y nginx python3-venv python3-pip python3-flask gunicorn avahi-daemon unzip curl
curl -fL -o /usr/local/bin/ttyd https://github.com/tsl0922/ttyd/releases/latest/download/ttyd.aarch64; chmod +x /usr/local/bin/ttyd

rm -f /etc/nginx/sites-enabled/default      # порт 80 належить панелі
mkdir -p /opt/portal /etc/portal /srv/sites /var/lib/portal
cp portal.py /opt/portal/

python3 - "$PW" "$U" <<'EOF'
import json, sys, secrets
json.dump({"password": sys.argv[1], "user": sys.argv[2], "secret": secrets.token_hex(32)},
          open('/etc/portal/config.json', 'w'))
EOF
printf 'TTYD_CRED="%s:%s"\n' "$U" "$PW" > /etc/portal/ttyd.env
chmod 600 /etc/portal/config.json /etc/portal/ttyd.env

# hotspot вмикає тільки сторож, а не автозапуск
nmcli connection modify hotspot connection.autoconnect no || true

cat > /usr/local/bin/wifi-watch.sh <<'EOF'
#!/bin/bash
hot() { nmcli -t -f NAME connection show --active | grep -qx hotspot; }
up()  { nmcli -t -f DEVICE,STATE device | grep -q '^wlan0:connected'; }
fallback() {
  nmcli device wifi rescan 2>/dev/null; sleep 6
  nmcli -t -f SSID,SIGNAL,SECURITY device wifi list > /var/lib/portal/scan.txt 2>&1
  nmcli connection up hotspot
}
sleep 25
bad=0
while true; do
  if [ -e /run/portal-busy ] || hot || up; then bad=0
  else bad=$((bad+1)); if [ $bad -ge 3 ]; then fallback; bad=0; fi
  fi
  sleep 15
done
EOF
chmod +x /usr/local/bin/wifi-watch.sh

cat > /etc/systemd/system/wifi-watch.service <<'EOF'
[Unit]
Description=Wi-Fi fallback to hotspot
After=NetworkManager.service
[Service]
ExecStart=/usr/local/bin/wifi-watch.sh
Restart=always
[Install]
WantedBy=multi-user.target
EOF

cat > /etc/systemd/system/portal.service <<'EOF'
[Unit]
Description=OpenStick portal
After=network.target
[Service]
WorkingDirectory=/opt/portal
ExecStart=/usr/bin/gunicorn -w 1 --threads 4 --timeout 900 -b 0.0.0.0:80 portal:app
Restart=always
[Install]
WantedBy=multi-user.target
EOF

cat > /etc/systemd/system/ttyd.service <<EOF
[Unit]
Description=Web terminal
After=network.target
[Service]
User=$U
EnvironmentFile=/etc/portal/ttyd.env
ExecStart=/bin/sh -c 'exec /usr/local/bin/ttyd -W -p 7681 -c "\$TTYD_CRED" bash -l'
Restart=always
[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now nginx avahi-daemon portal wifi-watch ttyd
echo
echo "Готово. Панель: http://$(hostname).local  або  http://IP_флешки"
echo "Термінал: порт 7681, логін $U"
