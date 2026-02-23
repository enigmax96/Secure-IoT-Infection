#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Kleinanzeigen Scraper (Lokale API). Follow steps in this repo to get API runnning: https://github.com/DanielWTE/ebay-kleinanzeigen-api
API has 2 endpoints:    GET /inserate -> gets all items for searchterm
                        GET /inserat -> gets all information for one given itemID

This script starts the API , searches for the items, gets detailed information about these items and sends a notification to discord.
"""

import os
import requests
import time
import datetime
import asyncio
import discord
import aiohttp
import signal
import logging
import subprocess
from dotenv import load_dotenv
from discord import Webhook

# Logging Setup
formatter = logging.Formatter('%(asctime)s %(levelname)-8s %(funcName)-30s %(message)s')
fh = logging.FileHandler("%s.log" % (os.path.basename(__file__)))
sh = logging.StreamHandler()
fh.setLevel(logging.DEBUG)
fh.setFormatter(formatter)
sh.setFormatter(formatter)
sh.setLevel(logging.INFO)
logger = logging.getLogger(__name__)
logger.addHandler(fh)
logger.addHandler(sh)
logger.setLevel(logging.DEBUG)
logger.propagate = False

load_dotenv()
WEBHOOK_URL = os.getenv('WEBHOOK_URL_KLEINANZEIGEN')
KEYWORDS = ["WC0030A", "EM6220", "WVC54G", "DH 3004", "SNH 1011", "LeFun", "SDR 3102N", "Summer Baby Zoom", "Zmodo Greet", "KK SP3"]
API_DIR = "/home/max/max/ebay/ebay-kleinanzeigen-api"

class Scraper:
    """
    Handles API Server opening and closing.
    Fetches Data from both API endpoints and sends Discord notifications.
    """
    def __init__(self, webhook, api_dir):
        self.webhook = webhook
        self.api_dir = api_dir
        self.api_process = None  

    def start_api(self):
        """
        Switches into the specified directory and runs the Uvicorn server in the background.
        """
        try:
            os.chdir(self.api_dir)
            self.api_process = subprocess.Popen(
                ["uvicorn", "main:app", "--reload"], 
                stdout=subprocess.PIPE, 
                stderr=subprocess.PIPE
            )
            logger.info(f"API started with PID: {self.api_process.pid}")
        except Exception as e:
            logger.error(f"Error starting API: {e}")
            self.api_process = None

    def stop_api(self):
        """
        Stops the running Uvicorn server.
        """
        if self.api_process:
            self.api_process.send_signal(signal.SIGTERM)
            self.api_process.wait()
            logger.info("API stopped successfully.")
            self.api_process = None
        else:
            logger.warning("No API process to terminate.")

    def fetch_data(self):
        """
        Sends GET request for all KEYWORDs to /inserate endpoint of API.
        Returns a dictionary with ItemID as key and information dictionary as value.
        """
        found_items = {}
        for keyword in KEYWORDS:
            url = "http://localhost:8000/inserate?"
            params = {"query": keyword, "page_count": 5}
            headers = {
                "accept": "application/json",
            }
            try:
                logger.info(f"Fetching items for {keyword}")
                response = requests.get(url, params=params, headers=headers)
                response.raise_for_status() 
                fetched_data = response.json()

                if not fetched_data.get("success"):
                    logger.info(f"API returned an error for {keyword=}")
                    continue
                
                for item in fetched_data.get("data", []):
                    itemID = item.get("adid")
                    found_items[itemID] = {
                        "url": item["url"],
                        "price": item.get("price"),
                        "title": item["title"],
                        "shipping": None,
                        "created_at": None,
                    }
            except requests.exceptions.RequestException as e:
                logger.info(f"Error fetching data: {e}")
        return found_items

        
    def get_detailed_info(self, fetched_data):
        """
        Sends GET request for each itemID to /inserat endpoint of API.
        Returns the dictionary updated with detailed information about the items.
        """
        
        for itemID in found_items.keys():
            url = f"http://localhost:8000/inserat/{itemID}"
            headers = {
                "accept": "application/json",
            }      
            try:
                logger.info(f"Fetching infos for {itemID=}")
                response = requests.get(url, itemID, headers=headers)
                response.raise_for_status() 
                item_info = response.json()

                if not item_info.get("success"):
                    logger.info(f"API returned an error for {itemID=}")
                    continue

                item_info = item_info.get("data", [])
                found_items[itemID]["created_at"] = item_info.get("extra_info", []).get("created_at", "unknown")
                found_items[itemID]["shipping"] = item_info.get("shipping", None)

            except requests.exceptions.RequestException as e:
                logger.info(f"Error fetching data: {e}")
        return found_items
 



    async def send_discord_notification(self, parsed_devices):
        """
        Sends a formatted Discord notification with the Kleinanzeigen results if the found_item is not older than a day.
        """
        async with aiohttp.ClientSession() as session:
            webhook = Webhook.from_url(self.webhook, session=session)
            logger.info(f"Discord Webhook Session started")

            for device in parsed_devices.values():
                date_obj = datetime.datetime.strptime(device["created_at"], "%d.%m.%Y").date()
                if (datetime.date.today() - date_obj).days <= 1:
                    embed = discord.Embed(title=device["title"], url=device['url'], description=f"\nPrice: {device['price']} € \nStarted: {device['created_at']} \nShipping: {device['shipping']}")
                    logger.info(f"Sending Discord notification for {device['title']}")
                    await webhook.send(content="@everyone", embed=embed, username="Kleinanzeigen Scraper")




if __name__ == '__main__':
    logger.info(f"Script running")
    scraper = Scraper(WEBHOOK_URL, API_DIR)

    # Fetch and prepare data
    scraper.start_api()    
    time.sleep(2) # little delay to make sure server is started completley
    found_items = scraper.fetch_data()
    info = scraper.get_detailed_info(found_items)
    scraper.stop_api()

    # Send Notifications via discord
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    loop.run_until_complete(scraper.send_discord_notification(info))
    loop.close()

