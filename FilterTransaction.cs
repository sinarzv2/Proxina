using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;

interface IFilterStore
{
    // A transaction is exclusive and all its calls are made on the thread that began it.
    // On failure the caller can abort without changing the last committed entries.
    void Begin();
    Guid Add(ConnectLayer layer, FilterPlan plan);
    void Remove(Guid id);
    void Commit();
    void Abort();
}

sealed class FilterPlanTransaction
{
    private readonly IFilterStore store;
    private readonly object gate = new object();
    private FilterPlan currentPlan;
    private Guid[] ownedIds = new Guid[0];

    public FilterPlanTransaction(IFilterStore store)
    {
        if (store == null)
            throw new ArgumentNullException("store");
        this.store = store;
    }

    public void Apply(FilterPlan plan)
    {
        if (plan == null)
            throw new ArgumentNullException("plan");
        Replace(plan);
    }

    public void Remove()
    {
        Replace(null);
    }

    private void Replace(FilterPlan plan)
    {
        lock (gate)
        {
            if (ReferenceEquals(plan, currentPlan))
                return;

            var nextIds = new Guid[plan == null ? 0 : 2];
            store.Begin();
            try
            {
                foreach (var id in ownedIds)
                    store.Remove(id);
                if (plan != null)
                {
                    nextIds[0] = store.Add(ConnectLayer.AleAuthConnectV4, plan);
                    nextIds[1] = store.Add(ConnectLayer.AleAuthConnectV6, plan);
                }
                store.Commit();
            }
            catch
            {
                store.Abort();
                throw;
            }

            ownedIds = nextIds;
            currentPlan = plan;
        }
    }
}

sealed class FilterPlanEntry
{
    public readonly ConnectLayer Layer;
    public readonly FilterPlan Plan;

    public FilterPlanEntry(ConnectLayer layer, FilterPlan plan)
    {
        Layer = layer;
        Plan = plan;
    }
}

sealed class InMemoryFilterStore : IFilterStore
{
    private readonly object gate = new object();
    private Dictionary<Guid, FilterPlanEntry> committed = new Dictionary<Guid, FilterPlanEntry>();
    private Dictionary<Guid, FilterPlanEntry> pending;
    private int adds;

    // Fixed for the transaction at Begin so a test can clear it before retrying.
    public int FailOnAddNumber { get; set; }
    private int failOnAdd;

    public void Begin()
    {
        Monitor.Enter(gate);
        try
        {
            if (pending != null)
                throw new InvalidOperationException("A transaction is already active.");
            pending = new Dictionary<Guid, FilterPlanEntry>(committed);
            adds = 0;
            failOnAdd = FailOnAddNumber;
        }
        catch
        {
            Monitor.Exit(gate);
            throw;
        }
    }

    public Guid Add(ConnectLayer layer, FilterPlan plan)
    {
        RequireTransaction();
        if (++adds == failOnAdd)
            throw new IOException("Injected filter add failure.");
        var id = Guid.NewGuid();
        pending.Add(id, new FilterPlanEntry(layer, plan));
        return id;
    }

    public void Remove(Guid id)
    {
        RequireTransaction();
        pending.Remove(id);
    }

    public void Commit()
    {
        RequireTransaction();
        committed = pending;
        End();
    }

    public void Abort()
    {
        RequireTransaction();
        End();
    }

    public Dictionary<Guid, FilterPlanEntry> Snapshot()
    {
        lock (gate)
            return new Dictionary<Guid, FilterPlanEntry>(committed);
    }

    private void RequireTransaction()
    {
        if (!Monitor.IsEntered(gate) || pending == null)
            throw new InvalidOperationException("No active transaction on this thread.");
    }

    private void End()
    {
        pending = null;
        Monitor.Exit(gate);
    }
}
