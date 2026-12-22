import { useCallback, useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import {
    ArrowUpCircleIcon,
    Check,
    MoreVertical,
    PanelsRightBottom,
    PinIcon,
    RectangleVertical,
    Settings,
    type LucideIcon,
} from "lucide-react";
import { WindowManager } from "@bindings/services";
import {
    DropdownMenu,
    DropdownMenuContent,
    DropdownMenuItem,
    DropdownMenuSeparator,
    DropdownMenuShortcut,
    DropdownMenuTrigger,
} from "@/components/DropdownMenu";
import { IconButton } from "@/components/buttons/IconButton";
import { Tooltip } from "@/components/Tooltip";
import { ProfileDropdown } from "@/modules/profiles/ProfileDropdown";
import { useClientVersion } from "@/contexts/ClientVersionContext";
import { cn } from "@/lib/cn";
import { formatShortcut, useKeyboardShortcut } from "@/hooks/useKeyboardShortcut";
import { useViewMode, type ViewMode } from "@/contexts/ViewModeContext";
import { useRestrictions } from "@/contexts/RestrictionsContext";
import { isMacOS, isWindows } from "@/lib/platform.ts";
import { useDirection } from "@/hooks/useDirection";

const SETTINGS_SHORTCUT = { key: ",", cmd: true } as const;

export const MainHeader = () => {
    const { t } = useTranslation();
    const [menuOpen, setMenuOpen] = useState(false);
    const { viewMode, setViewMode } = useViewMode();
    const { updateAvailable } = useClientVersion();
    const { mdm, features } = useRestrictions();
    const dir = useDirection();
    const pinSettingsRight = isMacOS();
    const [pinned, setPinned] = useState(false);

    useEffect(() => {
        WindowManager.MainPinned()
            .then(setPinned)
            .catch((err: unknown) => console.error("read window pin failed", err));
    }, []);

    const togglePin = () => {
        const next = !pinned;
        setPinned(next);
        WindowManager.SetMainPinned(next).catch((err: unknown) => {
            console.error("set window pin failed", err);
            setPinned(!next);
        });
    };

    const pinLabel = t(pinned ? "header.pin.on" : "header.pin.off");
    const pinSlot = (
        <Tooltip content={pinLabel}>
            <IconButton
                icon={PinIcon}
                iconSize={15}
                aria-label={pinLabel}
                aria-pressed={pinned}
                onClick={togglePin}
                className={cn(
                    "select-none hover:bg-nb-gray-800 dark:hover:bg-nb-gray-900",
                    pinned && "text-netbird hover:text-netbird",
                )}
                iconClassName={cn(!pinned && "text-nb-gray-200", pinned && "fill-current")}
            />
        </Tooltip>
    );

    const openSettings = useCallback(() => {
        setMenuOpen(false);
        WindowManager.OpenSettings("").catch((err: unknown) =>
            console.error("open settings window failed", err),
        );
    }, []);

    useKeyboardShortcut(SETTINGS_SHORTCUT, openSettings);

    const openAbout = () => {
        setMenuOpen(false);
        WindowManager.OpenSettings("about").catch((err: unknown) =>
            console.error("open settings (about) window failed", err),
        );
    };

    const openManageProfiles = () => {
        WindowManager.OpenSettings("profiles").catch((err: unknown) =>
            console.error("open settings (profiles) window failed", err),
        );
    };

    const selectMode = (mode: ViewMode) => {
        setMenuOpen(false);
        setViewMode(mode);
    };

    const profileSlot = features.disableProfiles ? null : (
        <ProfileDropdown onManageProfiles={openManageProfiles} />
    );

    const settingsSlot = (
        <div className={"relative"}>
            <DropdownMenu modal={false} open={menuOpen} onOpenChange={setMenuOpen}>
                <DropdownMenuTrigger asChild className={"wails-no-draggable"}>
                    <IconButton
                        icon={MoreVertical}
                        iconClassName={"text-nb-gray-200 wails-no-draggable"}
                        className={
                            "select-none hover:bg-nb-gray-800 data-[state=open]:bg-nb-gray-800 dark:hover:bg-nb-gray-900 dark:data-[state=open]:bg-nb-gray-900"
                        }
                        aria-label={t("header.menu.open")}
                        aria-haspopup={"menu"}
                        aria-expanded={menuOpen}
                    />
                </DropdownMenuTrigger>
                <DropdownMenuContent
                    align={pinSettingsRight && dir === "rtl" ? "start" : "end"}
                    sideOffset={8}
                    className={
                        "min-w-52 select-none data-[state=closed]:animate-none! data-[state=closed]:duration-0!"
                    }
                >
                    {updateAvailable && (
                        <>
                            <DropdownMenuItem onClick={openAbout}>
                                <div className={"flex items-center gap-2"}>
                                    <ArrowUpCircleIcon
                                        size={14}
                                        className={"text-netbird"}
                                        aria-hidden={"true"}
                                    />
                                    <span className={"text-netbird"}>
                                        {t("header.menu.updateAvailable")}
                                    </span>
                                </div>
                            </DropdownMenuItem>
                            <DropdownMenuSeparator />
                        </>
                    )}
                    <DropdownMenuItem onClick={openSettings}>
                        <div className={"flex w-full items-center gap-2"}>
                            <Settings size={14} aria-hidden={"true"} />
                            <span className={"flex-1"}>{t("header.menu.settings")}</span>
                            <DropdownMenuShortcut>
                                {formatShortcut(SETTINGS_SHORTCUT)}
                            </DropdownMenuShortcut>
                        </div>
                    </DropdownMenuItem>
                    {!mdm.disableAdvancedView && (
                        <>
                            <DropdownMenuSeparator />
                            <ViewModeItem
                                icon={RectangleVertical}
                                label={t("header.menu.defaultView")}
                                selected={viewMode === "default"}
                                onSelect={() => selectMode("default")}
                            />
                            <ViewModeItem
                                icon={PanelsRightBottom}
                                label={t("header.menu.advancedView")}
                                selected={viewMode === "advanced"}
                                onSelect={() => selectMode("advanced")}
                            />
                        </>
                    )}
                </DropdownMenuContent>
            </DropdownMenu>
            {updateAvailable && (
                <span
                    aria-hidden={"true"}
                    className={
                        "pointer-events-none absolute inset-e-1.5 top-1.5 flex h-2.5 w-2.5 items-center justify-center"
                    }
                >
                    <span
                        className={
                            "absolute inset-0 animate-ping rounded-full bg-netbird opacity-60"
                        }
                    />
                    <span className={"relative h-1.5 w-1.5 rounded-full bg-netbird"} />
                </span>
            )}
        </div>
    );

    return (
        <header
            className={cn(
                "wails-draggable relative z-10 shrink-0 cursor-default",
                "top-3 flex h-12 items-center",
            )}
        >
            {/* Windows narrower width compensates for the OS frame Wails counts differently than macOS.
                See https://github.com/wailsapp/wails/issues/3260 */}
            <div
                className={cn(
                    "grid shrink-0 grid-cols-3 items-center",
                    isWindows() ? "w-[364px]" : "w-[380px]",
                )}
            >
                <div />
                <div className={"ml-4 flex justify-center rtl:ml-1"}>{profileSlot}</div>
                <div />
            </div>
            <div
                className={cn(
                    "absolute top-1/2 flex -translate-y-1/2 items-center",
                    pinSettingsRight ? "right-[1.3rem]" : "inset-e-[1.3rem]",
                )}
            >
                {pinSlot}
                {settingsSlot}
            </div>
        </header>
    );
};

type ViewModeItemProps = {
    icon: LucideIcon;
    label: string;
    selected: boolean;
    onSelect: () => void;
};

const ViewModeItem = ({ icon: Icon, label, selected, onSelect }: ViewModeItemProps) => (
    <DropdownMenuItem onClick={onSelect} role={"menuitemradio"} aria-checked={selected}>
        <div className={"flex w-full items-center gap-2"}>
            <Icon size={14} aria-hidden={"true"} />
            <span className={"flex-1"}>{label}</span>
            {selected && <Check size={14} className={"text-netbird"} aria-hidden={"true"} />}
        </div>
    </DropdownMenuItem>
);
