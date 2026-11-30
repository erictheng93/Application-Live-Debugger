FROM --platform=linux/amd64 alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc AS guest
RUN apk add --no-cache cpio && apk add --no-cache --no-scripts linux-virt=6.6.142-r0 \
    && echo "d341acf38aca9f9af67641e3241ef1075c0368a59774485fa076f271182e8c00  /boot/vmlinuz-virt" | sha256sum -c - \
    && mkdir -p /guest/etc/apk && cp -r /etc/apk/keys /etc/apk/repositories /guest/etc/apk/ \
    && apk --root /guest --initdb add --no-cache --no-scripts alpine-base binutils bpftool=6.6.31-r0 python3 \
    && chroot /guest /bin/busybox --install -s /bin
ARG PHASE2_DB=0
RUN if [ "$PHASE2_DB" = 1 ]; then apk --root /guest add --no-cache --no-scripts postgresql16 py3-httpx=0.27.0-r1 py3-h2=4.1.0-r3 openssl; fi
COPY init ald_env.py /guest/
RUN mkdir -p /guest/dev /guest/proc /guest/sys /guest/work /guest/tmp \
    && cd /guest && find . | cpio -o -H newc | gzip -1 > /guest.cpio.gz

FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
RUN apk add --no-cache qemu-system-x86_64 cpio
COPY --from=guest /boot/vmlinuz-virt /kernel
COPY --from=guest /guest.cpio.gz /guest.cpio.gz
COPY boot /boot-guest
ENTRYPOINT ["/boot-guest"]
