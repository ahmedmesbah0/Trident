# Labelled runs on the live lab

T-0019 and T-0020, SRS M06-02 and M06-05. Blue self-tests with synthetic accounts and names.

`plan.py` writes [plan.json](plan.json): 228 runs, 276 one-minute windows, with split, label and exact steps. It is the ground truth, and it was committed before anything ran. The machines receive only times and steps.

| Platform | Harmless | Harmful | Scored feed |
|---|---|---|---|
| Windows, WS01 to DC01 | Logons, one or two mistyped passwords, a forgotten password, a service that keeps using an old one | Password spray, two passwords per user, spray without success, spray of 3 or 4 users (T1110.003) | DC01 Security log |
| Linux, LIN02 | Reading files, admin commands, a script with many commands, cron maintenance | New cron file, sudoers file or systemd unit, and a cron file with nothing after it (T1053.003, T1548.003, T1543.002) | auditd |
| Network, LIN01 to OPNsense | A few names, a busy page, hashed names of a content network | DNS tunnel in base32 or hex, 6 to 14 slow queries, data split over two labels (T1071.004) | Filter log and resolver log |

Each platform has 40 windows for training, 24 for validation and 28 held out, half of each harmful. A run is in one split only, and the order is mixed.

## Run it

```bash
bash lab/ct/endpoints.sh start
# copy soc.sh, build.py, plan.py, plan.json and evaluate_lab.py to /opt/trident/dataset on blue-soc, then there:
bash /opt/trident/dataset/soc.sh open       # second ingest with its own store
bash lab/dataset/collect.sh start           # laptop, about 95 minutes
bash lab/dataset/collect.sh fetch           # step times into local/dataset
bash /opt/trident/dataset/soc.sh close
```

While the store is open, the lab machines and OPNsense are redirected to a second ingest. The runs open no case on the real SOC, reach no GRC and cause no block. FortiGate records are never redirected, so none can enter the dataset.

`build.py` joins the plan with the stored records. A window takes every record of its feed, device and minute, including background. A run is dropped if one of its steps ran in another minute or left no record. `evaluate_lab.py` first chooses model and threshold on the validation runs, and that file is committed. Only then does it score the held-out runs, once.
