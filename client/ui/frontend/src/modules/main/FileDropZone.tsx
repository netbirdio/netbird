import { useCallback, useEffect, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { Events } from "@wailsio/runtime";
import * as ScrollArea from "@radix-ui/react-scroll-area";
import { Command } from "cmdk";
import { FileUpIcon, Search } from "lucide-react";
import { FileDrop } from "@bindings/services";
import type { PeerStatus } from "@bindings/services/models.js";
import * as Dialog from "@/components/dialog/Dialog";
import { cn } from "@/lib/cn";
import { formatErrorMessage } from "@/lib/errors";
import { reportPeerDropFailure } from "@/lib/filedrop";
import { shortenDns } from "@/lib/formatters";
import { useStatus } from "@/contexts/StatusContext";
import { useNavSection } from "@/contexts/NavSectionContext";
import { useViewMode } from "@/contexts/ViewModeContext";
import { usePeerDetail } from "@/contexts/PeerDetailContext";
import { isWindows } from "@/lib/platform.ts";
import { useRestrictions } from "@/contexts/RestrictionsContext";
import { dotClass, peerStatusLabelKey } from "@/modules/main/advanced/peers/Peers";

const EVENT_FILES_DROPPED = "netbird:files:dropped";
const DROP_TARGET_ATTRIBUTE = "data-file-drop-target";
const MAX_LISTED_NAMES = 2;

type FilesDropped = {
    paths: string[] | null;
    peerKey: string;
};

const baseName = (path: string): string => path.split(/[\\/]/).filter(Boolean).pop() ?? path;

export const FileDropZone = () => {
    const { t } = useTranslation();
    const { status } = useStatus();
    const { mdm } = useRestrictions();
    const { section, setSection } = useNavSection();
    const { viewMode, setViewMode } = useViewMode();
    const { selected } = usePeerDetail();
    const [paths, setPaths] = useState<string[] | null>(null);
    const isConnected = status?.status === "Connected";
    const peerRowsVisible = viewMode === "advanced" && section === "peers" && selected === null;

    useEffect(() => {
        const root = document.documentElement;
        let pressedInside = false;
        const onDown = () => {
            pressedInside = true;
            root.classList.remove(FILE_DRAG_OVER_CLASS);
        };
        const onMove = (event: PointerEvent) => {
            if ((event.buttons & 1) === 0) {
                pressedInside = false;
                root.classList.remove(FILE_DRAG_OVER_CLASS);
                return;
            }
            if (!pressedInside) root.classList.add(FILE_DRAG_OVER_CLASS);
        };
        const onUp = () => {
            pressedInside = false;
            root.classList.remove(FILE_DRAG_OVER_CLASS);
        };
        window.addEventListener("pointerdown", onDown, { capture: true });
        window.addEventListener("pointermove", onMove, { capture: true });
        window.addEventListener("pointerup", onUp, { capture: true });
        window.addEventListener("pointercancel", onUp, { capture: true });
        return () => {
            window.removeEventListener("pointerdown", onDown, { capture: true });
            window.removeEventListener("pointermove", onMove, { capture: true });
            window.removeEventListener("pointerup", onUp, { capture: true });
            window.removeEventListener("pointercancel", onUp, { capture: true });
            root.classList.remove(FILE_DRAG_OVER_CLASS);
        };
    }, []);

    useEffect(() => {
        if (!isConnected) return;
        document.body.setAttribute(DROP_TARGET_ATTRIBUTE, "");
        return () => document.body.removeAttribute(DROP_TARGET_ATTRIBUTE);
    }, [isConnected]);

    const showTransfers = useCallback(() => {
        setPaths(null);
        if (mdm.disableAdvancedView) return;
        setSection("files");
        setViewMode("advanced");
    }, [mdm.disableAdvancedView, setSection, setViewMode]);

    useEffect(() => {
        return Events.On(EVENT_FILES_DROPPED, (ev: { data: FilesDropped | FilesDropped[] }) => {
            const dropped = Array.isArray(ev.data) ? ev.data[0] : ev.data;
            const files = dropped?.paths ?? [];
            if (files.length === 0) return;
            const peerKey = dropped.peerKey;
            if (!peerKey) {
                setPaths(files);
                return;
            }
            FileDrop.Send(peerKey, files, "", false)
                .then(showTransfers)
                .catch((err: unknown) => {
                    reportPeerDropFailure({ peerKey, message: formatErrorMessage(err) });
                });
        });
    }, [showTransfers]);

    return (
        <>
            <div
                aria-hidden={"true"}
                className={cn(
                    "pointer-events-none fixed inset-y-0 left-0 z-50 hidden p-3",
                    "bg-nb-gray-940/95 in-[.file-drop-target-active]:flex",
                    !peerRowsVisible && "right-0",
                    peerRowsVisible && (isWindows() ? "w-[364px]" : "w-[380px]"),
                )}
            >
                <div
                    className={cn(
                        "flex flex-1 flex-col items-center justify-center gap-2 rounded-xl",
                        "border-[1.5px] border-dashed border-netbird bg-netbird/10",
                    )}
                >
                    <FileUpIcon size={28} className={"text-netbird"} />
                    <span className={"text-base font-semibold text-nb-gray-50"}>
                        {t("files.drop.title")}
                    </span>
                    <span className={"text-xs text-nb-gray-400"}>{t("files.drop.hint")}</span>
                </div>
            </div>
            {paths && isConnected && (
                <DropRecipientDialog
                    key={paths.join("\n")}
                    paths={paths}
                    onSent={showTransfers}
                    onCancel={() => setPaths(null)}
                />
            )}
        </>
    );
};

type DropRecipientDialogProps = {
    paths: string[];
    onSent: () => void;
    onCancel: () => void;
};

const DropRecipientDialog = ({ paths, onSent, onCancel }: DropRecipientDialogProps) => {
    const { t } = useTranslation();
    const { status } = useStatus();
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState<string | null>(null);

    const peers = useMemo(
        () =>
            (status?.peers ?? [])
                .filter((p) => p.ip !== "")
                .sort((a, b) =>
                    (a.fqdn || a.ip).toLowerCase().localeCompare((b.fqdn || b.ip).toLowerCase()),
                ),
        [status?.peers],
    );

    const summary = useMemo(() => {
        const names = paths.slice(0, MAX_LISTED_NAMES).map(baseName).join(", ");
        const more = paths.length - MAX_LISTED_NAMES;
        return more > 0 ? `${names} ${t("files.title.more", { count: more })}` : names;
    }, [paths, t]);

    const send = async (peer: PeerStatus) => {
        if (busy) return;
        setBusy(true);
        setError(null);
        try {
            await FileDrop.Send(peer.pubKey, paths, "", false);
            onSent();
        } catch (e) {
            setError(formatErrorMessage(e));
            setBusy(false);
        }
    };

    return (
        <Dialog.Root
            open
            onOpenChange={(next) => {
                if (!next) onCancel();
            }}
        >
            <Dialog.Content
                maxWidthClass={"max-w-xs"}
                showClose={false}
                className={"wails-no-draggable p-1 py-1 select-none"}
                srTitle={t("files.drop.pickTitle")}
            >
                <Command loop className={"flex flex-col"}>
                    <div className={"flex flex-col gap-0.5 px-2 pt-2 pb-1.5"}>
                        <span className={"text-xs font-medium text-nb-gray-100"}>
                            {t("files.drop.pickTitle")}
                        </span>
                        <span className={"truncate text-[0.7rem] text-nb-gray-400"}>{summary}</span>
                    </div>
                    <div className={"-mx-1 mb-1 h-px bg-nb-gray-850"} />
                    <div role={"search"} className={"flex h-8 items-center gap-2 px-2 pb-1"}>
                        <Search
                            size={14}
                            aria-hidden={"true"}
                            className={"shrink-0 text-nb-gray-200"}
                        />
                        <Command.Input
                            autoFocus
                            placeholder={t("files.send.search")}
                            aria-label={t("files.send.search")}
                            className={cn(
                                "w-full border-none bg-transparent text-xs outline-none",
                                "text-nb-gray-100 placeholder:text-nb-gray-300",
                            )}
                        />
                    </div>
                    <ScrollArea.Root type={"auto"} className={"overflow-hidden"}>
                        <ScrollArea.Viewport className={"max-h-64"}>
                            <Command.List>
                                <Command.Empty>
                                    <div className={noticeClass}>{t("files.send.empty")}</div>
                                </Command.Empty>
                                {peers.length === 0 && (
                                    <div className={noticeClass}>{t("files.send.noPeers")}</div>
                                )}
                                {peers.map((peer) => (
                                    <Command.Item
                                        key={peer.pubKey}
                                        value={`${peer.fqdn} ${peer.ip}`}
                                        disabled={busy}
                                        onSelect={() => void send(peer)}
                                        className={itemClass}
                                    >
                                        <span
                                            role={"img"}
                                            aria-label={t(peerStatusLabelKey(peer.connStatus))}
                                            className={cn(
                                                "h-1.5 w-1.5 shrink-0 rounded-full",
                                                dotClass(peer.connStatus),
                                            )}
                                        />
                                        <span className={"min-w-0 flex-1 truncate font-medium"}>
                                            {shortenDns(peer.fqdn) || peer.ip}
                                        </span>
                                    </Command.Item>
                                ))}
                            </Command.List>
                        </ScrollArea.Viewport>
                        <ScrollArea.Scrollbar
                            orientation={"vertical"}
                            className={"flex w-1.5 touch-none bg-transparent select-none"}
                        >
                            <ScrollArea.Thumb
                                className={cn(
                                    "relative flex-1 rounded-full",
                                    "bg-nb-gray-800 hover:bg-nb-gray-700",
                                )}
                            />
                        </ScrollArea.Scrollbar>
                    </ScrollArea.Root>
                    {error && <div className={"px-2 py-1.5 text-xs text-red-400"}>{error}</div>}
                </Command>
            </Dialog.Content>
        </Dialog.Root>
    );
};

const FILE_DRAG_OVER_CLASS = "file-drag-over";

const itemClass = cn(
    "my-0.5 flex cursor-default items-center gap-2",
    "rounded-md px-2 py-2 outline-none",
    "text-xs text-nb-gray-200",
    "data-[selected=true]:bg-nb-gray-850 data-[selected=true]:text-nb-gray-50",
    "data-[disabled=true]:opacity-40",
);

const noticeClass = "px-3 py-4 text-center text-[0.7rem] text-nb-gray-400";
