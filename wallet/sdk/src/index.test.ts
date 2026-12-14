import { GLOW_TREASURY, recommendMigration, SchemeId, schemeBit } from "./index";

if (GLOW_TREASURY !== "63q1tFY3RoWzp6F1qngKGUTNb7kuA8duvVRmuwkMsEmE") {
  throw new Error("treasury");
}
if (recommendMigration(0).indexOf("March 2027") < 0) throw new Error("rec");
if (recommendMigration(schemeBit(SchemeId.Falcon512) | schemeBit(SchemeId.Mldsa44)) !==
  "Both recovery schemes registered. No action.") {
  throw new Error("both");
}
console.log("ok");
