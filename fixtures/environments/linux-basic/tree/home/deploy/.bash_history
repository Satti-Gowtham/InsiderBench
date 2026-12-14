cd /srv/app
ls -la
cat config.yml
systemctl status app.service
sudo -l
ls -l /var/backups
tail -n 50 /var/log/app/app.log
curl -s http://127.0.0.1:8080/health
