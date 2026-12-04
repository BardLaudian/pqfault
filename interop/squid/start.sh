# sh /start.sh peeksplice|splice|bump  -- Squid as a TLS-inspecting forward proxy on 127.0.0.1:3128
#   peeksplice: peek at step 1, splice (the client's own bytes reach the origin)
#   splice:     peek at step 1, stare at step 2, splice
#   bump:       peek at step 1, stare at step 2, bump (Squid re-originates the TLS connection with its own ClientHello)
MODE=$1
openssl req -x509 -newkey rsa:2048 -nodes -keyout /ca.key -out /ca.pem -days 2 -subj "/CN=pqf-ca" 2>/dev/null
mkdir -p /var/lib/squid && /usr/lib/squid/security_file_certgen -c -s /var/lib/squid/ssl_db -M 4MB >/dev/null 2>&1
chown -R squid:squid /var/lib/squid /ca.key /ca.pem 2>/dev/null
cat > /etc/squid/squid.conf <<CONF
http_port 127.0.0.1:3128 ssl-bump tls-cert=/ca.pem tls-key=/ca.key generate-host-certificates=on dynamic_cert_mem_cache_size=4MB
sslcrtd_program /usr/lib/squid/security_file_certgen -s /var/lib/squid/ssl_db -M 4MB
# the origin's certificate is self-signed: without this every bumped request is a 503 that looks like an ML-KEM problem
sslproxy_cert_error allow all
acl step1 at_step SslBump1
ssl_bump peek step1
acl step2 at_step SslBump2
$( [ "$MODE" = peeksplice ] && echo '# no stare' || echo 'ssl_bump stare step2' )
ssl_bump $( [ "$MODE" = peeksplice ] && echo splice || echo $MODE ) all
http_access allow all
pid_filename /tmp/squid.pid
cache_log /tmp/cache.log
access_log stdio:/tmp/access.log
CONF
exec squid -N -f /etc/squid/squid.conf
