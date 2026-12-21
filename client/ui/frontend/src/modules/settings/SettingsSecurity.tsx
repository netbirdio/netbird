import { useTranslation } from "react-i18next";
import FancyToggleSwitch from "@/components/switches/FancyToggleSwitch";
import { SectionGroup } from "@/modules/settings/SettingsSection.tsx";
import { useSettings } from "@/contexts/SettingsContext.tsx";
import {
    PendingReconnectNote,
    usePendingReconnect,
} from "@/modules/settings/PendingReconnectNote.tsx";
import { useRestrictions } from "@/contexts/RestrictionsContext.tsx";
import type { Restrictions } from "@bindings/services/models.js";

function firewallHasControls(mdm: Restrictions["mdm"]): boolean {
    return !(mdm.blockInbound && mdm.blockLANAccess);
}

// encryptionVisibility decides which encryption toggles to show. ML-KEM and
// Rosenpass are mutually exclusive, so one the MDM forces on hides the other, and
// a mode toggle goes with its feature when the MDM forces that feature off.
function encryptionVisibility(mdm: Restrictions["mdm"]) {
    const mlkemForcedOff = mdm.mlkemEnabled && !mdm.mlkemForcedOn;
    const rosenpassForcedOff = mdm.rosenpassEnabled && !mdm.rosenpassForcedOn;
    const visible = {
        mlkemEnabled: !mdm.mlkemEnabled && !mdm.rosenpassForcedOn,
        mlkemStrict: !mdm.mlkemStrict && !mdm.rosenpassForcedOn && !mlkemForcedOff,
        rosenpassEnabled: !mdm.rosenpassEnabled && !mdm.mlkemForcedOn,
        rosenpassPermissive: !mdm.rosenpassPermissive && !mdm.mlkemForcedOn && !rosenpassForcedOff,
    };
    return { ...visible, any: Object.values(visible).some(Boolean) };
}

// securityTabHasControls reports whether the Security tab has anything left to
// show once the MDM-managed controls are hidden.
export function securityTabHasControls(mdm: Restrictions["mdm"]): boolean {
    return firewallHasControls(mdm) || encryptionVisibility(mdm).any;
}

export function SettingsSecurity() {
    const { t } = useTranslation();
    const { config, setField } = useSettings();
    const pending = usePendingReconnect();
    const { mdm } = useRestrictions();
    // Strict and permissive stay shown, disabled, while their feature is off:
    // the tab must not depend on the profile value to know whether it has a
    // control left.
    const show = encryptionVisibility(mdm);
    const showFirewallSection = firewallHasControls(mdm);

    return (
        <>
            {showFirewallSection && (
                <SectionGroup title={t("settings.security.section.firewall")}>
                    {!mdm.blockInbound && (
                        <FancyToggleSwitch
                            value={config.blockInbound}
                            note={<PendingReconnectNote pending={pending("blockInbound")} />}
                            onChange={(v) => setField("blockInbound", v)}
                            label={t("settings.security.blockInbound.label")}
                            helpText={t("settings.security.blockInbound.help")}
                        />
                    )}
                    {!mdm.blockLANAccess && (
                        <FancyToggleSwitch
                            value={config.blockLanAccess}
                            note={<PendingReconnectNote pending={pending("blockLanAccess")} />}
                            onChange={(v) => setField("blockLanAccess", v)}
                            label={t("settings.security.blockLan.label")}
                            helpText={t("settings.security.blockLan.help")}
                        />
                    )}
                </SectionGroup>
            )}

            {show.any && (
                <SectionGroup title={t("settings.security.section.encryption")}>
                    {show.mlkemEnabled && (
                        <FancyToggleSwitch
                            value={config.pqMlkemEnabled}
                            onChange={(v) => {
                                setField("pqMlkemEnabled", v);
                                if (v) {
                                    setField("rosenpassEnabled", false);
                                    setField("rosenpassPermissive", false);
                                } else {
                                    setField("pqMlkemStrict", false);
                                }
                            }}
                            label={t("settings.security.mlkem.label")}
                            helpText={t("settings.security.mlkem.help")}
                        />
                    )}
                    {show.mlkemStrict && (
                        <FancyToggleSwitch
                            value={config.pqMlkemStrict}
                            onChange={(v) => setField("pqMlkemStrict", v)}
                            label={t("settings.security.mlkemStrict.label")}
                            helpText={t("settings.security.mlkemStrict.help")}
                            disabled={!config.pqMlkemEnabled}
                        />
                    )}
                    {show.rosenpassEnabled && (
                        <FancyToggleSwitch
                            value={config.rosenpassEnabled}
                            note={<PendingReconnectNote pending={pending("rosenpassEnabled")} />}
                            onChange={(v) => {
                                setField("rosenpassEnabled", v);
                                if (v) {
                                    setField("pqMlkemEnabled", false);
                                    setField("pqMlkemStrict", false);
                                } else {
                                    setField("rosenpassPermissive", false);
                                }
                            }}
                            label={t("settings.security.rosenpass.label")}
                            helpText={
                                <>
                                    {t("settings.security.rosenpass.help")}
                                    <span className={"mt-1 block"}>
                                        {t("settings.security.rosenpass.mlkemExclusive")}
                                    </span>
                                    <span className={"mt-1 block"}>
                                        {t("settings.security.rosenpass.deprecated")}
                                    </span>
                                </>
                            }
                        />
                    )}
                    {show.rosenpassPermissive && (
                        <FancyToggleSwitch
                            value={config.rosenpassPermissive}
                            note={<PendingReconnectNote pending={pending("rosenpassPermissive")} />}
                            onChange={(v) => setField("rosenpassPermissive", v)}
                            label={t("settings.security.rosenpassPermissive.label")}
                            helpText={t("settings.security.rosenpassPermissive.help")}
                            disabled={!config.rosenpassEnabled}
                        />
                    )}
                </SectionGroup>
            )}
        </>
    );
}
