# Fixture generator image: spandsp from the Debian archive, used only inside this container.
# Nothing here enters the siphon-rtp build. Pinned by digest so a rebuild gives the same toolchain;
# the package versions in use are written into every manifest.json.
FROM debian:trixie@sha256:db311a288aef4e4e0a3c2c1de9a948150774c7a16ac449fc117c899faff8902c

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      faketime gcc libc6-dev libspandsp-dev libtiff-dev libtiff-tools netpbm python3 tshark \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /fixtures
COPY t38_session.c connect_tones.c gen_pages.py udptl_pcap.py check_pcap.py manifest.py generate.sh generate_tones.sh ./
RUN gcc -std=c11 -O2 -Wall -Wextra -Werror -o /usr/local/bin/t38_session t38_session.c -lspandsp -ltiff -lm \
 && gcc -std=c11 -O2 -Wall -Wextra -Werror -o /usr/local/bin/connect_tones connect_tones.c -lspandsp -ltiff -lm

ENTRYPOINT ["sh", "/fixtures/generate.sh", "/out"]
