"""Services: orchestrate modules, persist results, write audit events, seal runs.

This is the only layer the GUI talks to. Every service method can run in a
worker thread as long as it gets its own :class:`~asgard.storage.database.Database`.
"""
