#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Ebay Scraper (Browse API):
Fetches Ebay results for a given list of keywords, parses the results and sends notifications via Discord webhook.
"""

import os
import datetime
import asyncio
import discord
import aiohttp
import pytz
import logging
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

# Load environment variables
load_dotenv()
EBAY_ACCESS_TOKEN = os.getenv('EBAY_ACCESS_TOKEN')
WEBHOOK = os.getenv('WEBHOOK_URL')

# Keywords to search for
KEYWORDS = ["DCS-936L", "WC0030A", "EM6220", "WVC54G", "DH-3004", "SNH-1011", "ADC-v520", "LeFun C1", "SDR-3102N", "Summer Baby Zoom", "Zmodo Greet", "KK-SP3"]
MARKETPLACES = ["EBAY_DE", "EBAY_GB", "EBAY_FR", "EBAY_IT", "EBAY_ES", "EBAY_NL", "EBAY_BE_FR", "EBAY_BE_NL", "EBAY_AT", "EBAY_CH", "EBAY_IE", "EBAY_PL"]

class Scraper:
    """
    Handles Ebay data scraping, parsing and Discord notifications.
    """
    def __init__(self, access_token, webhook):
        self.access_token = access_token
        self.webhook = webhook
        self.base_url = "https://api.ebay.com/buy/browse/v1/item_summary/search"


    async def fetch_data(self):
        """
        Queries the eBay Browse API and retrieves item data  for each marketplace.
        Returns a dictionary with keywords as keys.
        """
        results = {}

        for marketplace in MARKETPLACES:
            headers = {
                "Authorization": f"Bearer {EBAY_ACCESS_TOKEN}",
                "X-EBAY-C-MARKETPLACE-ID": marketplace,
                "Content-Type": "application/json"
            }
            async with aiohttp.ClientSession() as session:
                for keyword in KEYWORDS:
                    params = {"q": keyword, "limit": "5"}
                    async with session.get(self.base_url, headers=headers, params=params) as response:
                        if response.status == 200:
                            data = await response.json()
                            results[keyword + marketplace] = data
                            logger.info(f"Fetched {len(data.get('itemSummaries', []))} items for {keyword} from {marketplace}")
                        else:
                            logger.error(f"Error fetching data for {keyword}: {response.status} {await response.text()} from {marketplace}")
        return results

    def parse_data(self, all_search_results):
        """
        Parses the Ebay API response into a structured list.
        """
        if not all_search_results:
            logger.info("No data to parse.")
            return None

        parsed_devices = []
        for keyword, search_result in all_search_results.items():
            items = search_result.get('itemSummaries', [])

            for item in items:
                item_creation_date = item.get('itemCreationDate', None)
                if item_creation_date:
                    item_creation_date = datetime.datetime.fromisoformat(item_creation_date.replace("Z", "+00:00"))
                    if item_creation_date >= datetime.datetime.now(pytz.utc) - datetime.timedelta(days=100):
                        logger.info(f"Found new device {item.get('title', 'Unknown')}")
                        parsed_devices.append({
                            'marketplace': item.get('listingMarketplaceId', 'Unknown'),
                            'title': item.get('title', 'Unknown'),
                            'price': item.get('price', {}).get('value', 'N/A'),
                            'currency': item.get('price', {}).get('currency', 'N/A'),
                            'url': item.get('itemWebUrl', '#'),
                            'start_time': item.get('itemCreationDate', 'Unknown')
                        })
        return parsed_devices


    async def send_discord_notification(self, parsed_devices):
        """
        Sends a formatted Discord notification with the Ebay search results if there are any.
        """
        async with aiohttp.ClientSession() as session:
            webhook = Webhook.from_url(self.webhook, session=session)
            logger.info(f"Discord Webhook Session started")

            if not parsed_devices:
                logger.info(f"Sending notification that no new devices were found")
                await webhook.send(content="No new devices found in the last 12 hours", username="Ebay Scraper")
                return

            for device in parsed_devices:
                embed = discord.Embed(title=device['title'], url=device['url'], description=f"Marketplace: {device['marketplace']}\nPrice: {device['price']} {device['currency']}\nStarted: {device['start_time']}")
                logger.info(f"Sending Discord notification for {device['title']}")
                await webhook.send(content="@everyone", embed=embed, username="Ebay Scraper")


if __name__ == '__main__':
    logger.info(f"Script running")
    scraper = Scraper(EBAY_ACCESS_TOKEN, WEBHOOK)

    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)

    raw_data = loop.run_until_complete(scraper.fetch_data())
    parsed_data = scraper.parse_data(raw_data)
    loop.run_until_complete(scraper.send_discord_notification(parsed_data))

    loop.close()
