import { describe, it, expect, beforeEach } from "vitest";
import { stringAsciiCV, uintCV } from "@stacks/transactions";

const ERR_NOT_AUTHORIZED = 100;
const ERR_INVALID_REPORT = 101;
const ERR_ALREADY_FLAGGED = 102;
const ERR_INVALID_THRESHOLD = 103;
const ERR_INVALID_CONFIDENCE = 104;
const ERR_FLAG_NOT_FOUND = 105;
const ERR_INVALID_REASON = 106;
const ERR_INVALID_WALLET = 107;
const ERR_UPDATE_NOT_ALLOWED = 108;
const ERR_INVALID_UPDATE_PARAM = 109;
const ERR_MAX_FLAGS_EXCEEDED = 110;
const ERR_INVALID_TIMESTAMP = 111;
const ERR_AUTHORITY_NOT_SET = 112;
const ERR_INVALID_VOTE_COUNT = 113;
const ERR_FLAG_EXPIRED = 114;
const ERR_INVALID_EXPIRY = 115;
const ERR_INVALID_CATEGORY = 116;
const ERR_INVALID_EVIDENCE = 117;
const ERR_INSUFFICIENT_PRIVILEGE = 118;
const ERR_PAUSED = 119;
const ERR_INVALID_STATUS = 120;

const FLAG_THRESHOLD = 50;
const MAX_CONFIDENCE = 100;
const MIN_CONFIDENCE = 0;
const MAX_FLAGS = 10000;
const DEFAULT_EXPIRY = 1440;

interface FlaggedWallet {
  reportId: number;
  flagTime: number;
  reason: string;
  confidence: number;
  voteCount: number;
  expiry: number;
  category: string;
  evidence: string;
  status: boolean;
}

interface ReportStatus {
  voteCount: number;
  approved: boolean;
  flagged: boolean;
  timestamp: number;
  reporter: string;
}

interface FlagUpdate {
  updateReason: string;
  updateConfidence: number;
  updateTimestamp: number;
  updater: string;
}

interface Result<T> {
  ok: boolean;
  value: T;
}

class FlaggingContractMock {
  state: {
    flagCounter: number;
    maxFlags: number;
    authorityContract: string | null;
    systemPaused: boolean;
    adminPrivilegeLevel: number;
    flaggedWallets: Map<string, FlaggedWallet>;
    reportStatus: Map<number, ReportStatus>;
    flagUpdates: Map<number, FlagUpdate>;
    walletFlagsByCategory: Map<string, number>;
  } = {
    flagCounter: 0,
    maxFlags: MAX_FLAGS,
    authorityContract: null,
    systemPaused: false,
    adminPrivilegeLevel: 10,
    flaggedWallets: new Map(),
    reportStatus: new Map(),
    flagUpdates: new Map(),
    walletFlagsByCategory: new Map(),
  };
  blockHeight: number = 0;
  caller: string = "ST1TEST";
  contractOwner: string = "ST1TEST";
  votingAddress: string = "STVOTING";
  oracleAddress: string = "STORACLE";

  constructor() {
    this.reset();
  }

  reset() {
    this.state = {
      flagCounter: 0,
      maxFlags: MAX_FLAGS,
      authorityContract: null,
      systemPaused: false,
      adminPrivilegeLevel: 10,
      flaggedWallets: new Map(),
      reportStatus: new Map(),
      flagUpdates: new Map(),
      walletFlagsByCategory: new Map(),
    };
    this.blockHeight = 0;
    this.caller = "ST1TEST";
    this.contractOwner = "ST1TEST";
    this.votingAddress = "STVOTING";
    this.oracleAddress = "STORACLE";
  }

  getFlagDetails(wallet: string): FlaggedWallet | null {
    return this.state.flaggedWallets.get(wallet) || null;
  }

  getReportStatus(reportId: number): ReportStatus | null {
    return this.state.reportStatus.get(reportId) || null;
  }

  getFlagUpdate(flagId: number): FlagUpdate | null {
    return this.state.flagUpdates.get(flagId) || null;
  }

  getWalletFlagCountByCategory(category: string, wallet: string): number {
    const key = `${category}-${wallet}`;
    return this.state.walletFlagsByCategory.get(key) || 0;
  }

  isWalletFlagged(wallet: string): Result<{ flagged: boolean; details: FlaggedWallet | null }> {
    const details = this.getFlagDetails(wallet);
    if (details) {
      return { ok: true, value: { flagged: details.status, details } };
    }
    return { ok: true, value: { flagged: false, details: null } };
  }

  setAuthorityContract(contractPrincipal: string): Result<boolean> {
    if (this.caller !== this.contractOwner) return { ok: false, value: ERR_NOT_AUTHORIZED };
    if (this.state.authorityContract !== null) return { ok: false, value: ERR_AUTHORITY_NOT_SET };
    this.state.authorityContract = contractPrincipal;
    return { ok: true, value: true };
  }

  pauseSystem(pause: boolean): Result<boolean> {
    if (this.caller !== this.contractOwner) return { ok: false, value: ERR_NOT_AUTHORIZED };
    this.state.systemPaused = pause;
    return { ok: true, value: true };
  }

  setMaxFlags(newMax: number): Result<boolean> {
    if (this.caller !== this.contractOwner) return { ok: false, value: ERR_NOT_AUTHORIZED };
    if (newMax <= 0) return { ok: false, value: ERR_MAX_FLAGS_EXCEEDED };
    this.state.maxFlags = newMax;
    return { ok: true, value: true };
  }

  flagWallet(
    reportId: number,
    wallet: string,
    reason: string,
    confidence: number,
    expiry: number,
    category: string,
    evidence: string,
    voteCount: number
  ): Result<number> {
    if (this.state.systemPaused) return { ok: false, value: ERR_PAUSED };
    if (!this.state.authorityContract) return { ok: false, value: ERR_AUTHORITY_NOT_SET };
    if (
      this.caller !== this.state.authorityContract &&
      this.caller !== this.votingAddress &&
      this.caller !== this.oracleAddress
    ) {
      return { ok: false, value: ERR_NOT_AUTHORIZED };
    }
    if (wallet === this.caller) return { ok: false, value: ERR_INVALID_WALLET };
    if (reason.length === 0 || reason.length > 256) return { ok: false, value: ERR_INVALID_REASON };
    if (confidence < MIN_CONFIDENCE || confidence > MAX_CONFIDENCE) return { ok: false, value: ERR_INVALID_CONFIDENCE };
    if (expiry <= 0) return { ok: false, value: ERR_INVALID_EXPIRY };
    if (!["phishing", "scam", "rugpull", "malware"].includes(category)) return { ok: false, value: ERR_INVALID_CATEGORY };
    if (evidence.length > 512) return { ok: false, value: ERR_INVALID_EVIDENCE };
    if (voteCount < 0) return { ok: false, value: ERR_INVALID_VOTE_COUNT };
    const report = this.getReportStatus(reportId);
    if (!report) return { ok: false, value: ERR_INVALID_REPORT };
    if (this.getFlagDetails(wallet)) return { ok: false, value: ERR_ALREADY_FLAGGED };
    if (voteCount < FLAG_THRESHOLD) return { ok: false, value: ERR_INVALID_REPORT };
    if (this.state.flagCounter >= this.state.maxFlags) return { ok: false, value: ERR_MAX_FLAGS_EXCEEDED };

    this.state.reportStatus.set(reportId, {
      voteCount,
      approved: true,
      flagged: true,
      timestamp: this.blockHeight,
      reporter: this.caller,
    });
    const flag: FlaggedWallet = {
      reportId,
      flagTime: this.blockHeight,
      reason,
      confidence,
      voteCount,
      expiry: this.blockHeight + expiry,
      category,
      evidence,
      status: true,
    };
    this.state.flaggedWallets.set(wallet, flag);
    const catKey = `${category}-${wallet}`;
    this.state.walletFlagsByCategory.set(catKey, this.getWalletFlagCountByCategory(category, wallet) + 1);
    const flagId = this.state.flagCounter;
    this.state.flagCounter++;
    return { ok: true, value: flagId };
  }

  updateFlag(wallet: string, newReason: string, newConfidence: number): Result<boolean> {
    if (this.state.systemPaused) return { ok: false, value: ERR_PAUSED };
    const flag = this.getFlagDetails(wallet);
    if (!flag) return { ok: false, value: ERR_FLAG_NOT_FOUND };
    const report = this.getReportStatus(flag.reportId);
    if (!report) return { ok: false, value: ERR_INVALID_REPORT };
    if (this.caller !== this.contractOwner && this.caller !== report.reporter) return { ok: false, value: ERR_NOT_AUTHORIZED };
    if (newReason.length === 0 || newReason.length > 256) return { ok: false, value: ERR_INVALID_REASON };
    if (newConfidence < MIN_CONFIDENCE || newConfidence > MAX_CONFIDENCE) return { ok: false, value: ERR_INVALID_CONFIDENCE };
    if (this.blockHeight > flag.expiry) return { ok: false, value: ERR_FLAG_EXPIRED };

    const updatedFlag: FlaggedWallet = { ...flag, reason: newReason, confidence: newConfidence };
    this.state.flaggedWallets.set(wallet, updatedFlag);
    this.state.flagUpdates.set(flag.reportId, {
      updateReason: newReason,
      updateConfidence: newConfidence,
      updateTimestamp: this.blockHeight,
      updater: this.caller,
    });
    return { ok: true, value: true };
  }

  removeFlag(wallet: string): Result<boolean> {
    if (this.state.systemPaused) return { ok: false, value: ERR_PAUSED };
    if (this.caller !== this.contractOwner) return { ok: false, value: ERR_NOT_AUTHORIZED };
    const flag = this.getFlagDetails(wallet);
    if (!flag) return { ok: false, value: ERR_FLAG_NOT_FOUND };
    const updatedFlag: FlaggedWallet = { ...flag, status: false };
    this.state.flaggedWallets.set(wallet, updatedFlag);
    const catKey = `${flag.category}-${wallet}`;
    const currentCount = this.getWalletFlagCountByCategory(flag.category, wallet);
    this.state.walletFlagsByCategory.set(catKey, currentCount > 0 ? currentCount - 1 : 0);
    return { ok: true, value: true };
  }

  getFlagCount(): Result<number> {
    return { ok: true, value: this.state.flagCounter };
  }

  checkFlagExpiry(wallet: string): Result<boolean> {
    const flag = this.getFlagDetails(wallet);
    if (!flag) return { ok: false, value: ERR_FLAG_NOT_FOUND };
    return { ok: true, value: this.blockHeight < flag.expiry };
  }
}

describe("FlaggingContract", () => {
  let contract: FlaggingContractMock;

  beforeEach(() => {
    contract = new FlaggingContractMock();
    contract.reset();
  });

  it("sets authority contract successfully", () => {
    const result = contract.setAuthorityContract("ST2TEST");
    expect(result.ok).toBe(true);
    expect(result.value).toBe(true);
    expect(contract.state.authorityContract).toBe("ST2TEST");
  });

  it("rejects setting authority by non-owner", () => {
    contract.caller = "ST3FAKE";
    const result = contract.setAuthorityContract("ST2TEST");
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_NOT_AUTHORIZED);
  });

  it("pauses system successfully", () => {
    const result = contract.pauseSystem(true);
    expect(result.ok).toBe(true);
    expect(result.value).toBe(true);
    expect(contract.state.systemPaused).toBe(true);
  });

  it("rejects pause by non-owner", () => {
    contract.caller = "ST3FAKE";
    const result = contract.pauseSystem(true);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_NOT_AUTHORIZED);
  });

  it("sets max flags successfully", () => {
    const result = contract.setMaxFlags(20000);
    expect(result.ok).toBe(true);
    expect(result.value).toBe(true);
    expect(contract.state.maxFlags).toBe(20000);
  });

  it("rejects set max flags by non-owner", () => {
    contract.caller = "ST3FAKE";
    const result = contract.setMaxFlags(20000);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_NOT_AUTHORIZED);
  });

  it("flags wallet successfully", () => {
    contract.setAuthorityContract("ST2TEST");
    contract.state.reportStatus.set(1, { voteCount: 60, approved: false, flagged: false, timestamp: 0, reporter: "ST1TEST" });
    contract.caller = "STVOTING";
    const result = contract.flagWallet(
      1,
      "STWALLET1",
      "Suspicious activity",
      80,
      DEFAULT_EXPIRY,
      "phishing",
      "Evidence link",
      60
    );
    expect(result.ok).toBe(true);
    expect(result.value).toBe(0);
    const flag = contract.getFlagDetails("STWALLET1");
    expect(flag?.reason).toBe("Suspicious activity");
    expect(flag?.confidence).toBe(80);
    expect(flag?.category).toBe("phishing");
    expect(flag?.status).toBe(true);
    const report = contract.getReportStatus(1);
    expect(report?.flagged).toBe(true);
    expect(contract.getWalletFlagCountByCategory("phishing", "STWALLET1")).toBe(1);
  });

  it("rejects flagging when paused", () => {
    contract.pauseSystem(true);
    const result = contract.flagWallet(
      1,
      "STWALLET1",
      "Suspicious activity",
      80,
      DEFAULT_EXPIRY,
      "phishing",
      "Evidence link",
      60
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_PAUSED);
  });

  it("rejects flagging without authority", () => {
    const result = contract.flagWallet(
      1,
      "STWALLET1",
      "Suspicious activity",
      80,
      DEFAULT_EXPIRY,
      "phishing",
      "Evidence link",
      60
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_AUTHORITY_NOT_SET);
  });

  it("rejects flagging by unauthorized caller", () => {
    contract.setAuthorityContract("ST2TEST");
    contract.caller = "ST3FAKE";
    const result = contract.flagWallet(
      1,
      "STWALLET1",
      "Suspicious activity",
      80,
      DEFAULT_EXPIRY,
      "phishing",
      "Evidence link",
      60
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_NOT_AUTHORIZED);
  });

  it("rejects flagging self", () => {
    contract.setAuthorityContract("ST2TEST");
    contract.caller = "STVOTING";
    const result = contract.flagWallet(
      1,
      "STVOTING",
      "Suspicious activity",
      80,
      DEFAULT_EXPIRY,
      "phishing",
      "Evidence link",
      60
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_INVALID_WALLET);
  });

  it("rejects invalid reason", () => {
    contract.setAuthorityContract("ST2TEST");
    contract.caller = "STVOTING";
    const result = contract.flagWallet(
      1,
      "STWALLET1",
      "",
      80,
      DEFAULT_EXPIRY,
      "phishing",
      "Evidence link",
      60
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_INVALID_REASON);
  });

  it("rejects invalid confidence", () => {
    contract.setAuthorityContract("ST2TEST");
    contract.caller = "STVOTING";
    const result = contract.flagWallet(
      1,
      "STWALLET1",
      "Suspicious activity",
      101,
      DEFAULT_EXPIRY,
      "phishing",
      "Evidence link",
      60
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_INVALID_CONFIDENCE);
  });

  it("rejects invalid category", () => {
    contract.setAuthorityContract("ST2TEST");
    contract.caller = "STVOTING";
    const result = contract.flagWallet(
      1,
      "STWALLET1",
      "Suspicious activity",
      80,
      DEFAULT_EXPIRY,
      "invalid",
      "Evidence link",
      60
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_INVALID_CATEGORY);
  });

  it("rejects already flagged wallet", () => {
    contract.setAuthorityContract("ST2TEST");
    contract.state.reportStatus.set(1, { voteCount: 60, approved: false, flagged: false, timestamp: 0, reporter: "ST1TEST" });
    contract.caller = "STVOTING";
    contract.flagWallet(
      1,
      "STWALLET1",
      "Suspicious activity",
      80,
      DEFAULT_EXPIRY,
      "phishing",
      "Evidence link",
      60
    );
    const result = contract.flagWallet(
      1,
      "STWALLET1",
      "Another reason",
      90,
      DEFAULT_EXPIRY,
      "scam",
      "More evidence",
      70
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_ALREADY_FLAGGED);
  });

  it("rejects low vote count", () => {
    contract.setAuthorityContract("ST2TEST");
    contract.state.reportStatus.set(1, { voteCount: 40, approved: false, flagged: false, timestamp: 0, reporter: "ST1TEST" });
    contract.caller = "STVOTING";
    const result = contract.flagWallet(
      1,
      "STWALLET1",
      "Suspicious activity",
      80,
      DEFAULT_EXPIRY,
      "phishing",
      "Evidence link",
      40
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_INVALID_REPORT);
  });

  it("updates flag successfully", () => {
    contract.setAuthorityContract("ST2TEST");
    contract.state.reportStatus.set(1, { voteCount: 60, approved: true, flagged: true, timestamp: 0, reporter: "ST1TEST" });
    contract.state.flaggedWallets.set("STWALLET1", {
      reportId: 1,
      flagTime: 0,
      reason: "Old reason",
      confidence: 70,
      voteCount: 60,
      expiry: 1440,
      category: "phishing",
      evidence: "Old evidence",
      status: true,
    });
    const result = contract.updateFlag("STWALLET1", "New reason", 90);
    expect(result.ok).toBe(true);
    expect(result.value).toBe(true);
    const flag = contract.getFlagDetails("STWALLET1");
    expect(flag?.reason).toBe("New reason");
    expect(flag?.confidence).toBe(90);
    const update = contract.getFlagUpdate(1);
    expect(update?.updateReason).toBe("New reason");
    expect(update?.updateConfidence).toBe(90);
    expect(update?.updater).toBe("ST1TEST");
  });

  it("rejects update when paused", () => {
    contract.pauseSystem(true);
    const result = contract.updateFlag("STWALLET1", "New reason", 90);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_PAUSED);
  });

  it("rejects update for non-existent flag", () => {
    const result = contract.updateFlag("STWALLET1", "New reason", 90);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_FLAG_NOT_FOUND);
  });

  it("rejects update by unauthorized caller", () => {
    contract.state.reportStatus.set(1, { voteCount: 60, approved: true, flagged: true, timestamp: 0, reporter: "STOTHER" });
    contract.state.flaggedWallets.set("STWALLET1", {
      reportId: 1,
      flagTime: 0,
      reason: "Old reason",
      confidence: 70,
      voteCount: 60,
      expiry: 1440,
      category: "phishing",
      evidence: "Old evidence",
      status: true,
    });
    contract.caller = "ST3FAKE";
    const result = contract.updateFlag("STWALLET1", "New reason", 90);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_NOT_AUTHORIZED);
  });

  it("rejects update with invalid reason", () => {
    contract.state.reportStatus.set(1, { voteCount: 60, approved: true, flagged: true, timestamp: 0, reporter: "ST1TEST" });
    contract.state.flaggedWallets.set("STWALLET1", {
      reportId: 1,
      flagTime: 0,
      reason: "Old reason",
      confidence: 70,
      voteCount: 60,
      expiry: 1440,
      category: "phishing",
      evidence: "Old evidence",
      status: true,
    });
    const result = contract.updateFlag("STWALLET1", "", 90);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_INVALID_REASON);
  });

  it("rejects update with invalid confidence", () => {
    contract.state.reportStatus.set(1, { voteCount: 60, approved: true, flagged: true, timestamp: 0, reporter: "ST1TEST" });
    contract.state.flaggedWallets.set("STWALLET1", {
      reportId: 1,
      flagTime: 0,
      reason: "Old reason",
      confidence: 70,
      voteCount: 60,
      expiry: 1440,
      category: "phishing",
      evidence: "Old evidence",
      status: true,
    });
    const result = contract.updateFlag("STWALLET1", "New reason", 101);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_INVALID_CONFIDENCE);
  });

  it("rejects update for expired flag", () => {
    contract.state.reportStatus.set(1, { voteCount: 60, approved: true, flagged: true, timestamp: 0, reporter: "ST1TEST" });
    contract.state.flaggedWallets.set("STWALLET1", {
      reportId: 1,
      flagTime: 0,
      reason: "Old reason",
      confidence: 70,
      voteCount: 60,
      expiry: 100,
      category: "phishing",
      evidence: "Old evidence",
      status: true,
    });
    contract.blockHeight = 101;
    const result = contract.updateFlag("STWALLET1", "New reason", 90);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_FLAG_EXPIRED);
  });

  it("removes flag successfully", () => {
    contract.state.flaggedWallets.set("STWALLET1", {
      reportId: 1,
      flagTime: 0,
      reason: "Reason",
      confidence: 80,
      voteCount: 60,
      expiry: 1440,
      category: "phishing",
      evidence: "Evidence",
      status: true,
    });
    const catKey = `phishing-STWALLET1`;
    contract.state.walletFlagsByCategory.set(catKey, 1);
    const result = contract.removeFlag("STWALLET1");
    expect(result.ok).toBe(true);
    expect(result.value).toBe(true);
    const flag = contract.getFlagDetails("STWALLET1");
    expect(flag?.status).toBe(false);
    expect(contract.state.walletFlagsByCategory.get(catKey)).toBe(0);
  });

  it("rejects remove when paused", () => {
    contract.pauseSystem(true);
    const result = contract.removeFlag("STWALLET1");
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_PAUSED);
  });

  it("rejects remove by non-owner", () => {
    contract.caller = "ST3FAKE";
    const result = contract.removeFlag("STWALLET1");
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_NOT_AUTHORIZED);
  });

  it("rejects remove for non-existent flag", () => {
    const result = contract.removeFlag("STWALLET1");
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_FLAG_NOT_FOUND);
  });

  it("gets flag count", () => {
    contract.state.flagCounter = 5;
    const result = contract.getFlagCount();
    expect(result.ok).toBe(true);
    expect(result.value).toBe(5);
  });

  it("checks flag expiry correctly", () => {
    contract.state.flaggedWallets.set("STWALLET1", {
      reportId: 1,
      flagTime: 0,
      reason: "Reason",
      confidence: 80,
      voteCount: 60,
      expiry: 1440,
      category: "phishing",
      evidence: "Evidence",
      status: true,
    });
    contract.blockHeight = 1000;
    const result = contract.checkFlagExpiry("STWALLET1");
    expect(result.ok).toBe(true);
    expect(result.value).toBe(true);
  });

  it("checks expired flag", () => {
    contract.state.flaggedWallets.set("STWALLET1", {
      reportId: 1,
      flagTime: 0,
      reason: "Reason",
      confidence: 80,
      voteCount: 60,
      expiry: 1440,
      category: "phishing",
      evidence: "Evidence",
      status: true,
    });
    contract.blockHeight = 1500;
    const result = contract.checkFlagExpiry("STWALLET1");
    expect(result.ok).toBe(true);
    expect(result.value).toBe(false);
  });

  it("rejects expiry check for non-existent flag", () => {
    const result = contract.checkFlagExpiry("STWALLET1");
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_FLAG_NOT_FOUND);
  });

  it("is wallet flagged correctly", () => {
    contract.state.flaggedWallets.set("STWALLET1", {
      reportId: 1,
      flagTime: 0,
      reason: "Reason",
      confidence: 80,
      voteCount: 60,
      expiry: 1440,
      category: "phishing",
      evidence: "Evidence",
      status: true,
    });
    const result = contract.isWalletFlagged("STWALLET1");
    expect(result.ok).toBe(true);
    expect(result.value.flagged).toBe(true);
  });

  it("is wallet not flagged", () => {
    const result = contract.isWalletFlagged("STWALLET1");
    expect(result.ok).toBe(true);
    expect(result.value.flagged).toBe(false);
  });

  it("parses parameters with Clarity types", () => {
    const reason = stringAsciiCV("Suspicious");
    const confidence = uintCV(80);
    expect(reason.value).toBe("Suspicious");
    expect(confidence.value).toEqual(BigInt(80));
  });
});