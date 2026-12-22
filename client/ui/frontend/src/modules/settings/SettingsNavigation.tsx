import { useTranslation } from "react-i18next";
import { Tooltip } from "@/components/Tooltip.tsx";
import { VerticalTabs } from "@/components/VerticalTabs.tsx";
import { UpdateBadge } from "@/modules/auto-update/UpdateBadge.tsx";
import { useClientVersion } from "@/contexts/ClientVersionContext.tsx";
import {
    BoltIcon,
    InfoIcon,
    LifeBuoyIcon,
    MonitorIcon,
    NetworkIcon,
    Share2Icon,
    ShieldIcon,
    SlidersHorizontalIcon,
    SquareTerminalIcon,
    UserCircleIcon,
} from "lucide-react";

type SettingsNavigationProps = {
    // The page owns tab visibility: a trigger shown for a tab the page does not
    // render is reset straight back to the default tab.
    visibleTabs: ReadonlySet<string>;
};

const triggers = [
    { value: "general", icon: SlidersHorizontalIcon, titleKey: "settings.tabs.general" },
    { value: "network", icon: NetworkIcon, titleKey: "settings.tabs.network" },
    { value: "security", icon: ShieldIcon, titleKey: "settings.tabs.security" },
    { value: "fileSharing", icon: Share2Icon, titleKey: "settings.tabs.fileSharing" },
    { value: "profiles", icon: UserCircleIcon, titleKey: "settings.tabs.profiles" },
    { value: "ssh", icon: SquareTerminalIcon, titleKey: "settings.tabs.ssh" },
    { value: "vnc", icon: MonitorIcon, titleKey: "settings.tabs.vnc" },
    { value: "advanced", icon: BoltIcon, titleKey: "settings.tabs.advanced" },
    { value: "troubleshooting", icon: LifeBuoyIcon, titleKey: "settings.tabs.troubleshooting" },
    { value: "about", icon: InfoIcon, titleKey: "settings.tabs.about" },
] as const;

export const SettingsNavigation = ({ visibleTabs }: SettingsNavigationProps) => {
    const { t } = useTranslation();
    const { updateAvailable } = useClientVersion();

    const aboutAdornment = updateAvailable ? (
        <Tooltip content={t("settings.tabs.updateAvailable")} side={"right"}>
            <UpdateBadge />
        </Tooltip>
    ) : undefined;

    return (
        <div className={"flex w-52 shrink-0 flex-col items-center select-none"}>
            <VerticalTabs.List aria-label={t("settings.nav.label")}>
                {triggers
                    .filter(({ value }) => visibleTabs.has(value))
                    .map(({ value, icon, titleKey }) => (
                        <VerticalTabs.Trigger
                            key={value}
                            value={value}
                            icon={icon}
                            title={t(titleKey)}
                            adornment={value === "about" ? aboutAdornment : undefined}
                        />
                    ))}
            </VerticalTabs.List>
        </div>
    );
};
