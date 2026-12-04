-- Server-side admin household counts only.
grant select on table
  public.inventory_items,
  public.shopping_categories,
  public.shopping_stores,
  public.shopping_lists,
  public.shopping_items,
  public.recipes,
  public.recipe_ingredients,
  public.meal_plans,
  public.activity_logs,
  public.purchase_transactions,
  public.purchase_transaction_items,
  public.purchase_item_edits
to service_role;
