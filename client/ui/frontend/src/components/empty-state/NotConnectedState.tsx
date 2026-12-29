import { GlobeOffIcon } from "lucide-react";
import { useTranslation } from "react-i18next";
import { useStatus } from "@/contexts/StatusContext.tsx";
import { EmptyState } from "./EmptyState";

export const NotConnectedState = () => {
    const { t } = useTranslation();
    const { status } = useStatus();
    const limitedAccess = !!status?.machineTunnelConnected && status.status !== "Connecting";
    return (
        <div className={"relative top-12 w-full"}>
            <EmptyState
                icon={GlobeOffIcon}
                title={t(limitedAccess ? "connect.status.limitedAccess" : "notConnected.title")}
                description={t("notConnected.description")}
            />
        </div>
    );
};
