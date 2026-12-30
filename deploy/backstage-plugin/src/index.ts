import { createComponentExtension, createPlugin } from '@backstage/core-plugin-api';

export const karonPlugin = createPlugin({
  id: 'karon',
});

export const EntityKaronRuntimeCard = karonPlugin.provide(
  createComponentExtension({
    name: 'EntityKaronRuntimeCard',
    component: {
      lazy: () => import('./KaronEntityCard').then((m) => m.EntityKaronRuntimeCard),
    },
  }),
);

export { KaronEntityCardView } from './KaronEntityCard';
export type { EntityKaronRuntimeCardProps, KaronEntityCardViewProps } from './KaronEntityCard';
export {
  buildKaronAppUrl,
  extractAppAttackPaths,
  getKaronAppId,
  isKaronAvailable,
  KARON_APP_ID_ANNOTATION,
  KARON_CRITICALITY_ANNOTATION,
  KARON_ENVIRONMENT_ANNOTATION,
  KARON_HAS_EOL_ANNOTATION,
  KARON_LEGACY_APP_ID_ANNOTATION,
  KaronClient,
  summarizeKaronEntity,
} from './api';
export type {
  BackstageEntityLike,
  BackstageEntityMetadata,
  KaronAppDetailResponse,
  KaronAppSummary,
  KaronAttackPath,
  KaronAttackPathPreview,
  KaronClientOptions,
  KaronComponentView,
  KaronEntitySummary,
  KaronHostSummary,
  KaronProcessView,
  KaronRiskTier,
  KaronRuntimeSummary,
  KaronServiceTopologyResponse,
  KaronTLSCertView,
  KaronTopologyEdge,
  KaronTopologyNode,
  KaronVulnerabilitySummary,
  KaronVulnImpactTarget,
} from './types';
