# Kubernetes pods and systemd units

What `debar update` and `debar scan` need to run in a pod or a unit. [Sizing memory and disk](./sizing-memory-and-disk.md) says how much memory and temporary space a scan takes.

## Kubernetes

A CronJob compiles the publisher's databases into an image on a claim, and a Job scans another claim with it. Build the container image yourself, with `debar` and `debar-compiler` in `/usr/local/bin` and a shell and `mkdir` for the init containers. You make two claims more: `debar-source` with the databases, as the publisher's mirroring tool fills a folder, and `debar-files` with what to scan. Until the first update has published, a scan has no image.

```yaml
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: debar-db}
spec: {accessModes: [ReadWriteOnce], resources: {requests: {storage: 8Gi}}}
---
apiVersion: batch/v1
kind: CronJob
metadata: {name: debar-update}
spec:
  schedule: "37 */4 * * *"
  concurrencyPolicy: Forbid
  jobTemplate: {spec: {backoffLimit: 0, template: {spec: {
    restartPolicy: Never,
    automountServiceAccountToken: false,
    securityContext: &user {runAsNonRoot: true, runAsUser: 10001, runAsGroup: 10001,
      fsGroup: 10001, fsGroupChangePolicy: OnRootMismatch, seccompProfile: {type: RuntimeDefault}},
    initContainers: [{name: folders, image: &image registry.example.com/debar:1,
      command: [sh, -c, "mkdir -p -m 700 /var/lib/debar/own && mkdir -p -m 700 /var/lib/debar/own/updates"],
      securityContext: &locked {readOnlyRootFilesystem: true, allowPrivilegeEscalation: false,
        capabilities: {drop: [ALL]}},
      volumeMounts: [{name: db, mountPath: /var/lib/debar}]}],
    containers: [{name: update, image: *image,
      command: [debar, update, --from, /srv/source,
        --image.path=/var/lib/debar/own/image, --update.directory=/var/lib/debar/own/updates],
      securityContext: *locked,
      resources: {requests: {memory: 4Gi}, limits: {memory: 6Gi}},
      volumeMounts: [{name: db, mountPath: /var/lib/debar},
        {name: source, mountPath: /srv/source, readOnly: true}]}],
    volumes: [{name: db, persistentVolumeClaim: {claimName: debar-db}},
      {name: source, persistentVolumeClaim: {claimName: debar-source, readOnly: true}}]}}}}
---
apiVersion: batch/v1
kind: Job
metadata: {name: debar-scan}
spec: {backoffLimit: 0, template: {spec: {
  restartPolicy: Never,
  automountServiceAccountToken: false,
  securityContext: {runAsNonRoot: true, runAsUser: 10001, runAsGroup: 10001,
    fsGroup: 10001, fsGroupChangePolicy: OnRootMismatch, seccompProfile: {type: RuntimeDefault}},
  initContainers: [{name: folders, image: &image registry.example.com/debar:1,
    command: [mkdir, -p, -m, "700", /scratch/spill],
    securityContext: &locked {readOnlyRootFilesystem: true, allowPrivilegeEscalation: false,
      capabilities: {drop: [ALL]}},
    volumeMounts: [{name: scratch, mountPath: /scratch}]}],
  containers: [{name: scan, image: *image,
    command: [debar, scan, --image, /var/lib/debar/own/image,
      --spill.directory=/scratch/spill, /srv/files],
    securityContext: *locked,
    resources: {requests: {memory: 3Gi}, limits: {memory: 4Gi}},
    volumeMounts: [{name: db, mountPath: /var/lib/debar},
      {name: files, mountPath: /srv/files, readOnly: true},
      {name: scratch, mountPath: /scratch}]}],
  volumes: [{name: db, persistentVolumeClaim: {claimName: debar-db, readOnly: true}},
    {name: files, persistentVolumeClaim: {claimName: debar-files, readOnly: true}},
    {name: scratch, emptyDir: {}}]}}}
```

- **The pod makes its own folders.** Debar refuses a volume's root that another user owns as the folder of `image.path`, and an `emptyDir` on disk as `spill.directory`. A folder the pod makes inside it with `mkdir -m 700` serves.
- **`fsGroupChangePolicy: OnRootMismatch`**, in every pod that mounts `debar-db`. Without it the kubelet gives the group write permission on the image and the update folder at every mount, and Debar refuses both. The scan Job takes it with `readOnly: true` on the claim, not only on the mount.
- **Room for the next update.** While it holds the images in use, `debar-db` must still have twice `update.image-size` free, 4 GiB by default, or every update after the first is refused and the scans go on with the old image.
- **The memory limit goes on the container.** Debar sizes itself from the limit it can see. One set only on the pod may not be visible inside the container: Debar then sizes itself from the node's memory and is killed.
- Both claims that hold the image are `ReadWriteOnce` here, so the pods run on one node.

## systemd

Run the update and every scan as one user, here `debar`: an image that user published is refused to a scan run by any other, including root and a `DynamicUser`. The filesystem of `/var/lib/debar` needs the same room as the claim above.

`debar-update.service`, with the databases in `/srv/debar-source`:

```ini
[Unit]
Description=Debar update

[Service]
Type=oneshot
User=debar
StateDirectory=debar debar/updates
ExecStart=/usr/local/bin/debar update --from /srv/debar-source
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
PrivateNetwork=yes
NoNewPrivileges=yes
CapabilityBoundingSet=
MemoryMax=6G
MemoryDenyWriteExecute=yes
LockPersonality=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
RestrictNamespaces=yes
RestrictAddressFamilies=none
SystemCallArchitectures=native
SystemCallFilter=@system-service @sandbox
UMask=0077
```

`debar-update.timer`, enabled with `systemctl enable --now debar-update.timer`:

```ini
[Unit]
Description=Debar update every four hours

[Timer]
OnCalendar=*-*-* 0/4:37:00
Persistent=true

[Install]
WantedBy=timers.target
```

`debar-scan.service` is `debar-update.service` with no `StateDirectory` line and these three lines in place of their namesakes:

```ini
Description=Debar scan
ExecStart=/usr/local/bin/debar scan /srv/incoming
MemoryMax=4G
```

With `PrivateTmp=yes` the unit sees an empty `/tmp` and `/var/tmp` of its own: to scan the host's, take that line out, or the scan finds nothing there and exits 0. To scan `/home`, `/root` or `/run/user`, take out `ProtectHome=yes`, which hides them.

The unit exits 1 on a detection, so the unit shows as failed, as it does for a file not wholly scanned (2) or not scanned (3).

`MemoryMax=` is the limit Debar sizes itself from; it does not read `MemoryHigh=`. `SystemCallFilter` needs `@sandbox`: `@system-service` alone does not hold the calls Debar confines itself with.

## When it does not run

Each of these is loud, and none gives `clean`.

| What you see | Why | What to change |
| --- | --- | --- |
| `has permissions 664 … only a file no one may write is mapped` (scan, exit 4), or `has permissions 2770, so other users could write in it` (update, exit 1) | `fsGroup` without `OnRootMismatch` changed the volume | Set it in every pod, then repair the volume once, in a pod that may write it: `chmod -R g-w /var/lib/debar/own && chmod a-w /var/lib/debar/own/image`, and `chmod 600` on a `proxy-credentials` file in `update.directory` |
| `bytes free and the update needs` (update, exit 1) | The claim or disk has no room for another image beside those kept | Make it larger, or lower `update.image-size` to a little above the size of the image |
| `has no sticky bit`: `spill-write-failed` (exit 3), or exit 4 with `spill.check-at-start` | `spill.directory` is an `emptyDir` on disk itself | Name a folder the pod makes inside it |
| `is owned by user 0, not by this user` | A volume's root holds `image.path`, or `update.own-databases` is a ConfigMap or a folder of root's | Use a folder of the update's own user; in a pod, copy the ConfigMap's files into one it makes |
| `cannot copy … into /var/tmp before mapping it: Read-only file system` | The claim is on a filesystem Debar does not map in place | Give both pods `--image.copy-directory=` a folder they make, with room for the image, about 500 MB |
| `proxy-credentials: Too many levels of symbolic links` | The file is a link, as a mounted Secret's is | Copy it into `update.directory` with `install -m 600` |
| The unit ends with `status=31/SYS`, or exit 4 with `cannot confine this process … Operation not permitted`, or `cannot start …debar-compiler: Operation not permitted` | The system call filter lacks `@sandbox` | Add it; leave `confinement.required` on |
| `the compiler was ended by signal 31` or `signal 9`, `as an allocation past update.compile-memory ends it` | The system call filter (31) or the container's or unit's memory limit (9), not that setting | Add `@sandbox`, or raise the limit |
| `cannot read /proc/meminfo` (exit 4) | `ProcSubset=pid` | Remove it, or give `memory.budget` a size |
| `cannot inspect …/updates: No such file or directory` | `StateDirectory=debar` alone | `StateDirectory=debar debar/updates` |
| `is owned by user …, who could make it writable while in use` (exit 4) | The scan runs as another user than the update | Use one `User=` |
| The unit ends with `status=25/XFSZ` and no message | `LimitFSIZE=` is below what the spill writes | Remove it |
| `cannot make the private spill directory …: Permission denied` | The user may not list `spill.directory` | Give it mode 1777, or name a folder of the user's own |

## Killed for memory

A scan killed for memory exits 137 in a container (`OOMKilled`) and ends a unit with `Result=oom-kill`. It has written results only for the files it had finished, so take no result for the others. The spill file has no name, so its space is free at once. An empty private directory stays in `spill.directory`, and the next start removes it. An update killed while compiling leaves the image in use as it was; the next update removes what it left and publishes.
