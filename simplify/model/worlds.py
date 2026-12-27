"""The worlds. Each covers a part of the events completely."""
from model import ANNA, BORIS, CAROL, F, G, Setup

A1, A2 = ("Anna's laptop", ANNA, "full"), ("Anna's desktop", ANNA, "full")
B1, B2 = ("Boris's laptop", BORIS, "full"), ("Boris's phone", BORIS, "full")
C1 = ("Carol's laptop", CAROL, "full")
WEB = ("Boris's browser", BORIS, "page")
WEBROWS = ("Boris's browser", BORIS, "page with rows")

X, BP, AP = ("the shared item", F), ("Boris's private item", BORIS), ("Anna's private item", ANNA)
Y = ("the item in Office", G)
CX = ("Carol's item in Finance", F, CAROL)      # only its creator (or the admin) may edit it


def w(name, devices, items, changes=(), losses=(), look="both", joined=(2, 2, 2), lying=False, typed_on=(), removable=(0, 1, 2),
      ticks="usual", areas=(F,), moves=(), empty=(), **budget):
    return Setup(name, tuple(devices), tuple(items), frozenset(changes), frozenset(losses), budget, joined, lying, look,
                 ticks, tuple(typed_on), tuple(removable), areas, tuple(moves), tuple(empty))


TWO_B, TWO_C = (2, 2, None), (2, None, 2)       # Anna with Boris, Anna with Carol
ALL_LOSSES = ("restore", "put back", "put back all", "wipe")

WORLDS = {x.name: x for x in [
    w("tiny", [A1, B1], [X], ["remove"], ["restore"], edit=1, team=1, backup=1, loss=1),
    # one loss of the server, the information file may be lost too
    w("removal", [A1, A2, B1], [X], ["remove"], ALL_LOSSES, removable=(CAROL,), edit=1, team=1, backup=1, loss=1, file=1),
    w("removal of a member with a device", [A1, B1, C1], [X], ["remove"], ALL_LOSSES, removable=(CAROL,), edit=1, team=1,
      backup=1, loss=1, file=1),
    w("handover", [A1, A2, B1], [X], ["hand over"], ALL_LOSSES, joined=TWO_B, team=1, backup=1, loss=1, file=1),
    w("handover, edit", [A1, B1], [X], ["hand over"], ALL_LOSSES, joined=TWO_B, edit=1, team=1, backup=1, loss=1, file=1),
    w("handover and removal", [A1, B1], [X], ["hand over", "remove"], ALL_LOSSES, removable=(CAROL,), team=2, backup=1, loss=1,
      file=1),
    w("keys", [A1, B1, B2], [BP], [], ALL_LOSSES, joined=TWO_B, edit=1, backup=1, loss=1, keys=1, file=1),
    w("password", [A1, B1, B2], [BP], [], ALL_LOSSES, joined=TWO_B, backup=1, loss=1, password=2, file=1),
    w("keys and password", [A1, B1, B2], [BP], [], ALL_LOSSES, joined=TWO_B, backup=1, loss=1, keys=1, password=1, file=1),
    w("admin's keys", [A1, A2, B1], [X], [], ALL_LOSSES, joined=TWO_B, backup=1, loss=1, keys=1, password=1, file=1),
    w("edits", [A1, B1], [X], [], ALL_LOSSES, joined=TWO_B, edit=2, delete=1, backup=1, loss=1, spoil=1),
    w("private edits", [A1, B1, B2], [BP], [], ALL_LOSSES, joined=TWO_B, edit=2, backup=1, loss=1, typed_on=(1, 2)),
    w("lower right", [A1, B1], [X], ["take right", "read only", "share"], ALL_LOSSES, joined=TWO_B, edit=1, team=2, backup=1,
      loss=1, file=1),
    w("joining", [A1, C1], [X], ["admit"], ALL_LOSSES, joined=(2, None, None), edit=1, team=2, backup=1, loss=1, file=1),
    w("joining, two admin devices", [A1, A2, C1], [X], ["admit"], ALL_LOSSES, joined=(2, None, None), team=1, backup=1, loss=1,
      file=1),
    w("browser", [A1, WEB], [X, BP], [], ALL_LOSSES, joined=TWO_B, edit=2, backup=1, loss=1, password=1),
    w("browser with rows", [A1, WEBROWS], [X, BP], [], ALL_LOSSES, joined=TWO_B, edit=2, backup=1, loss=1),
    w("browser and laptop", [A1, B1, WEB], [BP], [], ALL_LOSSES, joined=TWO_B, edit=1, backup=1, loss=1, password=1, file=1),
    w("removal, no edits", [A1, A2, B1], [X], ["remove"], ALL_LOSSES, removable=(CAROL,), team=1, backup=1, loss=1, file=1),
    w("removal, one device each", [A1, B1], [X], ["remove"], ALL_LOSSES, removable=(CAROL,), edit=1, team=1, backup=1, loss=1, file=1),
    w("removal of a member with a device, no edits", [A1, B1, C1], [X], ["remove"], ALL_LOSSES, removable=(CAROL,), team=1, backup=1,
      loss=1, file=1),
    w("removal of a member with a device, two devices", [A1, C1], [X], ["remove"], ALL_LOSSES, joined=TWO_C, edit=1, team=1, backup=1,
      loss=1, file=1),
    w("admin's keys, no password", [A1, A2, B1], [X], [], ALL_LOSSES, joined=TWO_B, backup=1, loss=1, keys=1, file=1),
    w("admin's keys and password, alone", [A1, A2], [X], [], ALL_LOSSES, joined=(2, None, None), backup=1, loss=1, keys=1, password=1,
      file=1),
    w("edits and a deletion", [A1, B1], [X], [], ALL_LOSSES, joined=TWO_B, edit=2, delete=1, backup=1, loss=1),
    w("edits and a damaged row", [A1, B1], [X], [], ALL_LOSSES, joined=TWO_B, edit=2, backup=1, loss=1, spoil=1, file=1),
    # two losses
    w("two losses, removal", [A1, A2], [X], ["remove"], ALL_LOSSES, joined=TWO_C, team=1, backup=1, loss=2, file=1),
    w("two losses, handover", [A1, B1], [X], ["hand over"], ALL_LOSSES, joined=TWO_B, team=1, backup=1, loss=2, file=1),
    w("two losses, edits", [A1, B1], [X], [], ALL_LOSSES, joined=TWO_B, edit=2, backup=1, loss=2),
    w("two losses, keys", [A1, B1], [BP], [], ALL_LOSSES, joined=TWO_B, backup=1, loss=2, keys=1, file=1),
    w("two losses, password", [A1, B1], [BP], [], ALL_LOSSES, joined=TWO_B, backup=1, loss=2, password=1, file=1),
    w("two losses, two starts", [A1, A2], [X], [], ALL_LOSSES, joined=(2, None, None), backup=1, loss=2, file=1),
    w("two losses, damaged row", [A1, B1], [X], [], ALL_LOSSES, joined=TWO_B, edit=1, backup=1, loss=2, spoil=1),
    w("two losses, lost device", [A1, B1], [X], ["hand over"], ALL_LOSSES, joined=TWO_B, team=1, backup=1, loss=2, file=1, lost=1),
    # a lost device, a damaged row, a start without need, wrong ticks, a former admin who starts
    w("lost device, handover", [A1, B1], [X], ["hand over"], ALL_LOSSES, joined=TWO_B, team=1, backup=1, loss=1, file=1, lost=1),
    w("lost device, removal", [A1, A2, B1], [X], ["remove"], ALL_LOSSES, removable=(CAROL,), team=1, backup=1, loss=1, file=1, lost=1),
    w("lost device, keys", [A1, B1, B2], [BP], [], ALL_LOSSES, joined=TWO_B, backup=1, loss=1, keys=1, file=1, lost=1),
    w("lost device, admin", [A1, B1], [X], [], ALL_LOSSES, joined=TWO_B, backup=1, loss=1, keys=1, password=1, file=1, lost=1),
    w("removal and damaged row", [A1, B1], [X], ["remove"], ALL_LOSSES, removable=(CAROL,), edit=1, team=1, backup=1, loss=1, spoil=1,
      file=1),
    w("needless starts", [A1, A2, B1], [X], ["hand over"], ["restore"], joined=TWO_B, team=1, backup=1, loss=1, command=1),
    w("former admin starts", [A1, B1], [X], ["hand over"], ALL_LOSSES, joined=TWO_B, team=1, backup=1, loss=1, file=1, stale=1,
      command=1),
    w("any ticks", [A1, B1], [X], ["remove", "hand over"], ALL_LOSSES, removable=(CAROL,), edit=1, team=1, backup=1, loss=1, file=1,
      ticks="any"),
    w("rare pairs", [A1, B1], [X], [], ALL_LOSSES, joined=TWO_B, edit=1, backup=1, loss=1, file=1, spoil=1, lost=1, command=1),
    w("rare pairs, ticks", [A1, B1], [X], ["remove"], ALL_LOSSES, removable=(CAROL,), team=1, backup=1, loss=1, file=1, spoil=1, lost=1,
      command=1, ticks="any"),
    w("rare pairs, former admin", [A1, B1], [X], ["hand over"], ALL_LOSSES, joined=TWO_B, team=1, backup=1, loss=1, file=1, spoil=1,
      lost=1, stale=1, command=1, ticks="any"),
    w("former admin, lost device", [A1, B1], [X], ["hand over"], ALL_LOSSES, joined=TWO_B, team=1, backup=1, loss=1, file=1, lost=1,
      stale=1, command=1),
    w("former admin, damaged row", [A1, B1], [X], ["hand over"], ALL_LOSSES, joined=TWO_B, team=1, backup=1, loss=1, spoil=1, stale=1,
      command=1),
    w("former admin, any ticks", [A1, B1], [X], ["hand over"], ALL_LOSSES, joined=TWO_B, team=1, backup=1, loss=1, file=1, stale=1,
      command=1, ticks="any"),
    w("any ticks, lost device", [A1, B1], [X], ["remove"], ALL_LOSSES, removable=(CAROL,), team=1, backup=1, loss=1, file=1, lost=1,
      ticks="any"),
    w("any ticks, damaged row, needless start", [A1, B1], [X], ["remove"], ALL_LOSSES, removable=(CAROL,), team=1, backup=1, loss=1,
      spoil=1, command=1, ticks="any"),
    w("damaged row, lost device", [A1, B1], [X], [], ALL_LOSSES, joined=TWO_B, edit=1, backup=1, loss=1, file=1, spoil=1, lost=1),
    w("damaged row, needless start", [A1, B1], [X], [], ALL_LOSSES, joined=TWO_B, edit=1, backup=1, loss=1, file=1, spoil=1, command=1),
    w("lost device, needless start", [A1, B1], [X], [], ALL_LOSSES, joined=TWO_B, edit=1, backup=1, loss=1, file=1, lost=1, command=1),
    w("three losses", [A1, B1], [X], [], ALL_LOSSES, joined=TWO_B, edit=1, backup=1, loss=3),
    w("two losses, former admin", [A1, B1], [X], ["hand over"], ALL_LOSSES, joined=TWO_B, team=1, backup=1, loss=2, file=1, stale=1),
    w("former admin, damaged row, file lost", [A1, B1], [X], ["hand over"], ALL_LOSSES, joined=TWO_B, team=1, backup=1, loss=1, file=1,
      spoil=1, stale=1),
    w("former admin, damaged row, lost device", [A1, B1], [X], ["hand over"], ALL_LOSSES, joined=TWO_B, team=1, backup=1, loss=1,
      lost=1, spoil=1, stale=1),
    # the attackers' stories
    w("taken out, then shared", [A1, B1], [X], ["share"], ALL_LOSSES, joined=(2, 0, None), edit=1, delete=1, team=1, backup=1, loss=1,
      typed_on=(0,)),
    w("two folders", [A1, B1], [X, Y], ["take right"], ALL_LOSSES, joined=TWO_B, areas=(F, G), edit=1, team=1, backup=1, loss=1,
      typed_on=(1,), removable=(BORIS,)),
    w("moved to another folder", [A1, B1], [X, Y], [], ALL_LOSSES, joined=(2, (2, 0), None), areas=(F, G), moves=((0, 1), (1, 0)),
      empty=(1,), move=1, edit=1, backup=1, loss=1),
    w("private folder shared", [A1, B1], [AP, Y], ["share private"], ALL_LOSSES, joined=(2, 0, None), areas=(F, G), moves=((0, 1),),
      empty=(1,), edit=1, team=1, backup=1, loss=1),
    w("handover, private folder", [A1, B1], [X, AP], ["hand over"], ALL_LOSSES, joined=TWO_B, team=1, backup=1, loss=1),
    w("items with a creator", [A1, B1, C1], [CX], [], ALL_LOSSES, edit=1, backup=1, loss=1, typed_on=(2,)),
    w("former admin forges a right", [A1, B1, C1], [X], ["hand over"], ALL_LOSSES, joined=(2, 2, 0), team=1, backup=1, loss=1, forge=1),
    w("a member seizes the role", [A1, B1, C1], [X], ["remove"], ALL_LOSSES, removable=(CAROL,), team=1, backup=1, loss=1, seize=1),
    w("forgotten password", [A1, A2, B1], [X], [], ALL_LOSSES, joined=TWO_B, backup=1, loss=1, password=1, forget=1, file=1),
    w("download again from Settings", [A1, B1], [X], [], ALL_LOSSES, joined=TWO_B, edit=2, backup=1, loss=1, again=1),
    # no loss at all
    w("ordinary", [A1, A2, B1, C1], [X], ["remove", "hand over", "take right", "share", "read only", "new key", "admit"], [],
      edit=1, team=2),
    w("ordinary, own changes", [A1, B1, B2], [X, BP], ["remove", "new key"], [], removable=(BORIS,), edit=1, team=1, keys=1, password=1,
      lost=1),
    # large, only to a depth
    w("everybody", [A1, A2, B1, C1, WEB], [X, BP], ["remove", "hand over", "take right"], ALL_LOSSES, removable=(CAROL,), edit=2, team=2,
      backup=1, loss=2, keys=1, password=1, file=1, spoil=1, lost=1, command=1),
    # a lying server
    w("liar, one edit", [A1, B1], [X], [], [], joined=TWO_B, edit=1, lying=True),
    w("liar, one device", [A1], [X], [], [], joined=TWO_B, edit=2, lying=True),
    w("liar, claims a loss, one device", [A1], [X], [], [], joined=TWO_B, edit=1, loss=1, lying=True),
    w("liar, removal, one device", [A1], [X], ["remove"], [], removable=(CAROL,), edit=1, team=2, lying=True),
    w("liar, removal and an edit, one device", [A1], [X], ["remove"], [], removable=(CAROL,), edit=1, team=1, lying=True),
    w("liar, removal, two devices", [A1, B1], [X], ["remove"], [], removable=(CAROL,), team=1, loss=1, lying=True),
    w("liar, edits", [A1, B1], [X], [], [], joined=TWO_B, edit=3, lying=True),
    w("liar, claims a loss", [A1, B1], [X], [], [], joined=TWO_B, edit=2, loss=1, lying=True),
    w("liar, removal", [A1, B1], [X], ["remove"], [], removable=(CAROL,), edit=1, team=2, loss=1, lying=True),
    w("liar, two admin devices", [A1, A2], [X], ["remove"], [], joined=TWO_C, edit=1, team=2, loss=1, lying=True),
    w("liar, forged row", [A1, B1], [X], ["remove"], [], removable=(CAROL,), edit=1, team=1, loss=1, forge=1, lying=True),
    w("liar, handover", [A1, B1], [X], ["hand over"], [], joined=TWO_B, team=2, loss=1, lying=True),
]}
