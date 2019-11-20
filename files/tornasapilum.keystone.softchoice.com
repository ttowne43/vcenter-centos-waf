# HTTPS  server tornasapilum.keystone.softchoice.com
# Updated by AJM June 19 2019 18:04
#==========================================================================
  server {
# Set proxy specifics and set variables
          proxy_redirect     off;
          proxy_set_header   Host             $host;
          proxy_set_header   X-Real-IP        $remote_addr;
          proxy_set_header   X-Forwarded-For  $proxy_add_x_forwarded_for;
          proxy_max_temp_file_size 0;


          large_client_header_buffers 4 16k;
          client_max_body_size       10m;
          client_body_buffer_size    1m;

          proxy_connect_timeout      90;
          proxy_send_timeout         90;
          proxy_read_timeout         90;

          proxy_buffer_size          4k;

          proxy_buffers              4 32k;
          proxy_temp_file_write_size 64k;

# Set SSL specifics
          ssl_session_timeout  5m;
          ssl_protocols TLSv1.2;
          ssl_ciphers  RC4:HIGH:!aNULL:!MD5;
          ssl_prefer_server_ciphers   on;
          ssl_verify_client off;
          ssl                  on;


      listen       192.168.251.8:443 ssl;
      server_name tornasapilum.keystone.softchoice.com;
      ssl_certificate /etc/nginx/ssl/Serinf.pem;
      ssl_certificate_key /etc/nginx/ssl/Serinf.pem;




  #log seetings for server
      access_log /var/log/nginx/tornasapilum.keystone.softchoice.com.access.log;
      error_log  /var/log/nginx/tornasapilum.keystone.softchoice.com.error.log debug;

    location / {
#         include           /etc/nginx/naxsi.rules;
       ModSecurityEnabled on;
       ModSecurityConfig /etc/nginx/modsec/modsec_includes.conf;
       proxy_set_header X-Frame-Options SAMEORIGIN;
       proxy_set_header X-Content-Type-Options nosniff;
       proxy_set_header X-XSS-Protection "1; mode=block";
       proxy_set_header Strict-Transport-Security "max-age=31536000; includeSubDomains";
       proxy_set_header X-Robots-tag none;
       proxy_set_header X-Permitted-Cross-Domain-Policies none;
       proxy_set_header X-Real-IP $remote_addr;
       proxy_set_header X-Forwarded-Host $server_name;
       proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
       proxy_set_header X-Forwarded-Proto $scheme;
       proxy_set_header Host $host;
       proxy_hide_header 'x-frame-options';
       proxy_pass https://tor-nms-nasapi01.serinf.com;

# GEOblocking
       if ($allowed_country = yes) {
       set $exclusions 1;
       }


       if ($exclusions = "0") {
       return 403;

       }
       location /RequestDenied {
       return 406;
   }
}
}

