FROM alpine:3.21
RUN apk add --no-cache samba
COPY smb.conf /etc/samba/smb.conf
RUN mkdir -p /shares/public && chmod 777 /shares/public
# A file to read without writing first: smb-guest-desired can't take a write
# (Samba exits on the FLUSH there, see the compose file).
COPY seed/seeded.txt /shares/public/seeded.txt
EXPOSE 445
HEALTHCHECK --interval=2s --timeout=3s --retries=10 \
    CMD nc -z localhost 445
CMD ["smbd", "--foreground", "--no-process-group", "--debug-stdout"]
