# How to install the superlight mirage-firewall for Qubes OS by using saltstack
# Tested on Qubes v4.3 and mirage v0.9.5
# (the form with the pinned release below: tested with test/salt/run.py only)
# The release named by Release below is downloaded in a qube. dom0 installs it only if its sha256 is Sha256.
# After the install, you have to switch your AppVMs to use the mirage firewall vm created by this script e.g. by using "Qubes Global Settings"
# inspired by: https://github.com/one7two99/my-qubes/tree/master/mirage-firewall

# the default template is used. Possible optimization is to use a minimal one
{% set DownloadVMTemplate = salt['cmd.shell']("qubes-prefs default_template") %}

{% set DownloadVM = "DownloadVmMirage" %}
{% set MirageFW = "sys-mirage-fw" %}
{% set GithubUrl = "https://github.com/mirage/qubes-mirage-firewall" %}
{% set KernelFileName = "qubes-firewall.xen" %}
{% set MirageInstallDir = "/var/lib/qubes/vm-kernels/mirage-firewall" %}

# The release to install, and the sha256 of its qubes-firewall.xen: to install another release, change both.
# The hash is in the file qubes-firewall-release.sha256 of the repository at the release's tag. Take it from
# a checkout you trust, not from the download page the image comes from.
{% set Release = "v0.9.5" %}
{% set Sha256 = "2bfb49696e59a8ffbb660399e52bd82ffadbd02437d282eb8daab568b3261999" %}
{% set MaxImageBytes = 64 * 1024 * 1024 %}

# Both go into commands that run in dom0 as root: nothing else than a version and a hash gets there.
{% if not Release is match('^v[0-9]+([.][0-9]+){1,3}$') %}{{ raise("Release is not a version like v0.9.5: nothing installed") }}{% endif %}
{% if not Sha256 is match('^[0-9a-f]{64}$') %}{{ raise("Sha256 is not the sha256 of the release's qubes-firewall.xen: nothing installed") }}{% endif %}

# Nothing to do when this release is there already, that is, its image: version.txt alone does not say
# that the hash was ever compared. A newer release is left alone.
{% set Newest = salt['cmd.shell']("{ echo '" ~ Release ~ "'; cat '" ~ MirageInstallDir ~ "/version.txt'; } 2>/dev/null | sort -V | tail -n 1") %}
{% set Installed = salt['cmd.shell']("cat '" ~ MirageInstallDir ~ "/version.txt' 2>/dev/null || true") %}
{% set Image = salt['cmd.shell']("cat '" ~ MirageInstallDir ~ "/vmlinuz' 2>/dev/null | sha256sum | head -c 64") %}
{% if Newest != Release %}

# (what version.txt says is not repeated here: it may have come from a qube)
newer-release-left-alone:
  test.show_notification:
    - text: "{{ MirageInstallDir }}/version.txt names a release newer than {{ Release }}, or none: nothing was installed, and the image there was not checked. To install {{ Release }}, remove that file."

{% elif Installed != Release or Image != Sha256 %}

create-downloader-VM:
  qvm.vm:
     - name: {{ DownloadVM }}
     - present:
       - template: {{ DownloadVMTemplate }}
       - label: red
     - prefs:
       - template: {{ DownloadVMTemplate }}
       - include-in-backups: false

{% set DownloadBinary = GithubUrl ~ "/releases/download/" ~ Release ~ "/" ~ KernelFileName %}

download-and-unpack-in-DownloadVM4mirage:
  cmd.run: 
    - names:
      - qvm-run --pass-io {{ DownloadVM }} {{ "'curl --fail -L -O " ~ DownloadBinary ~ "'" }}
    - require: 
      - create-downloader-VM

# The hash is checked here, not in the qube that made the download. A file that is too large or not the
# pinned one is removed; the kernel that is installed stays as it is.
copy-mirage-kernel-to-dom0:
  cmd.run: 
    - name: |
        new='{{ MirageInstallDir }}/vmlinuz.new'
        mkdir -p '{{ MirageInstallDir }}' || exit 1
        qvm-run --pass-io --no-gui {{ DownloadVM }} {{ "'cat " ~ KernelFileName ~ "'" }} | head -c {{ MaxImageBytes }} > "$new"
        if echo "{{ Sha256 }}  $new" | sha256sum -c -; then
            chmod 0644 "$new" && mv -f "$new" '{{ MirageInstallDir }}/vmlinuz'
        else
            echo "the image from {{ DownloadVM }} is not {{ Release }} as pinned in this file: not installed"
            rm -f "$new"; exit 1
        fi
    - require: 
      - download-and-unpack-in-DownloadVM4mirage

update-version:
  cmd.run: 
    - names: 
      - echo '{{ Release }}' > '{{ MirageInstallDir ~ "/version.txt" }}'
    - require: 
      - copy-mirage-kernel-to-dom0

create-sys-mirage-fw:
  qvm.vm:
    - name: {{ MirageFW }}
    - present:
      - class: StandaloneVM
      - label: black
    - prefs:
      - kernel: mirage-firewall
      - kernelopts:
      - include-in-backups: False
      - memory: 32
      - maxmem: 32
      - netvm: sys-net
      - provides-network: True
      - vcpus: 1
      - virt-mode: pvh
      - audiovm: ""
    - features:
      - enable:
        - qubes-firewall
        - no-default-kernelopts
        - skip-update
    - require: 
      - copy-mirage-kernel-to-dom0


cleanup-in-DownloadVM:
  cmd.run:
   - names:
      - qvm-run -a --pass-io --no-gui {{ DownloadVM }} "{{ "rm " ~ KernelFileName }}"
   - require: 
     - update-version 

remove-DownloadVM4mirage:
  qvm.absent:
    - name: {{ DownloadVM }}
    - require: 
      - cleanup-in-DownloadVM

{% endif %}
