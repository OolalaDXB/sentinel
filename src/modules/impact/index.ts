/**
 * Module « impact » (schéma modules/impact/001) : ce qu'un problème coûte,
 * en clients et en montants. L'hôte calcule ; l'écran lit.
 */
export interface IssueImpact {
  clients: number;
  staff: number;
  anonymous: number;
  checkout_blocked: boolean;
  pending_orders: Array<{ currency: string; count: number; total: number }>;
}

/** Un impact à montrer ? Rien de connu ⇒ rien à dire, jamais un « 0 client » inventé. */
export function hasImpact(i: IssueImpact | null | undefined): i is IssueImpact {
  return !!i && (i.clients > 0 || i.staff > 0 || i.anonymous > 0 || i.checkout_blocked || i.pending_orders.length > 0);
}
