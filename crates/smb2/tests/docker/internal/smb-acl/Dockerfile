FROM alpine:3.21
RUN apk add --no-cache samba acl attr
COPY smb.conf /etc/samba/smb.conf
# Two accounts, so a test can watch one of them being kept out.
RUN mkdir -p /shares/acls /shares/modes /shares/noacls && chmod 777 /shares/* \
    && adduser -D testuser && adduser -D otheruser \
    && printf "testpass\ntestpass\n" | smbpasswd -a -s testuser \
    && printf "testpass\ntestpass\n" | smbpasswd -a -s otheruser
# Files as other programs on a NAS leave them, with nothing but a Unix mode.
RUN mkdir /shares/modes/seed && cd /shares/modes/seed \
    && for mode in 600 640 644; do echo old > $mode.txt && chmod $mode $mode.txt; done \
    && ln -s 600.txt link.txt \
    && chown -h -R testuser:testuser . && chmod 777 .
EXPOSE 445
HEALTHCHECK --interval=2s --timeout=3s --retries=10 \
    CMD nc -z localhost 445
CMD ["smbd", "--foreground", "--no-process-group", "--debug-stdout"]
