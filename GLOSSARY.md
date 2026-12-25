# IPS

The words this sensor's code, log and documents use, each for one thing.

## What is looked for

**Rule**:
A named attack with one **Pattern**, the ports it applies to and an **Action**.
_Avoid_: Signature

**Pattern**:
The literal text a **Rule** looks for, whatever its upper and lower case.
_Avoid_: Needle

**Action**:
What a **Rule** may lead to: `block`, or `alert` for one that is too often wrong to ban for.

**Payload**:
The bytes a packet carries for the application.
_Avoid_: Body, data

## What is found

**Hit**:
One **Rule** whose **Pattern** occurs in what was inspected.
_Avoid_: Match

**Detection**:
One packet with at least one **Hit**. However many rules it trips, it counts once.
_Avoid_: Event, incident

**Alert**:
The log line that tells of a **Detection**, or of several alike.

**Source**:
The address a packet says it comes from. Whether that is true is a separate question: see **Proven**.
_Avoid_: Attacker, client

## What is done about it

**Alert mode**:
Detections are reported, nobody is banned.

**Block mode**:
A **Source** that reaches the **Threshold** is banned, if it is **Proven** and not on the **Allowlist**.

**Threshold**:
How many **Detections** in how short a time make a **Source** worth a **Ban**.

**Proven**:
Said of a **Source** that has shown it receives what is sent to its address, by completing a handshake. A forger cannot.
_Avoid_: Verified, blockable

**Allowlist**:
Addresses that are reported like any other and never banned.
_Avoid_: Whitelist

**Ban**:
The firewall's refusal of everything from one address, until it ends or is lifted. The log and the settings call making one a block.
_Avoid_: Blacklist

**Ledger**:
The sensor's own list of the **Bans** that should be in force. The firewall is compared with it and put right.

## What says it works

**Health line**:
The sensor's own report, once a minute: what it is doing and what it could not inspect.

**Baseline**:
How many attacks and ordinary requests were flagged when detection was last measured.
